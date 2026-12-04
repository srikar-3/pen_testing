import io
import re
import zipfile
from pathlib import PurePosixPath

MAX_ARCHIVE = 5 * 1024 * 1024
MAX_FILES = 300
MAX_FILE_SIZE = 500 * 1024
ALLOWED_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".htm", ".php", ".java", ".json", ".yml", ".yaml", ".toml", ".ini", ".txt"}

PATTERNS = [
    ("High", "Possible hardcoded secret", re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
    ("High", "TLS certificate verification disabled", re.compile(r"(?i)verify\s*=\s*False")),
    ("High", "Potential unsafe shell execution", re.compile(r"(?i)shell\s*=\s*True")),
    ("High", "Potential dynamic code execution", re.compile(r"(?i)\b(eval|exec)\s*\(")),
    ("Medium", "Potential SQL string construction", re.compile(r"(?i)(execute|executemany)\s*\(\s*['\"][^'\"]*(%s|\+|\.format)")),
    ("Medium", "Potential permissive CORS configuration", re.compile(r"(?i)Access-Control-Allow-Origin\s*[:=]\s*['\"]\*['\"]")),
    ("Low", "Debug mode may be enabled", re.compile(r"(?i)debug\s*[:=]\s*True")),
]


def _line_number(text, match_start):
    return text.count("\n", 0, match_start) + 1


def analyze_source_zip(file_storage):
    raw = file_storage.read(MAX_ARCHIVE + 1)
    if len(raw) > MAX_ARCHIVE:
        raise ValueError("ZIP archive is too large. Maximum size is 5 MB.")
    findings = []
    scanned_files = 0
    skipped_files = []
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        raise ValueError("Upload a valid ZIP archive of the authorized source code.")

    with archive:
        members = archive.infolist()
        if len(members) > MAX_FILES:
            raise ValueError(f"Archive contains too many entries. Maximum is {MAX_FILES}.")
        total_uncompressed = sum(item.file_size for item in members)
        if total_uncompressed > 15 * 1024 * 1024:
            raise ValueError("Archive expansion exceeds the 15 MB safety limit.")
        for item in members:
            if item.flag_bits & 0x1:
                raise ValueError("Encrypted ZIP entries are not accepted.")
            mode = item.external_attr >> 16
            if mode and (mode & 0o170000) == 0o120000:
                raise ValueError("Symbolic-link entries are not accepted in source archives.")
            if item.is_dir():
                continue
            path = PurePosixPath(item.filename)
            if path.is_absolute() or ".." in path.parts:
                skipped_files.append(item.filename)
                continue
            if item.file_size > MAX_FILE_SIZE:
                skipped_files.append(item.filename)
                continue
            if path.suffix.lower() not in ALLOWED_EXTENSIONS and path.name not in {".env.example"}:
                continue
            try:
                text = archive.read(item).decode("utf-8", errors="replace")
            except Exception:
                skipped_files.append(item.filename)
                continue
            scanned_files += 1
            for severity, title, pattern in PATTERNS:
                for match in pattern.finditer(text):
                    findings.append({
                        "file": item.filename,
                        "line": _line_number(text, match.start()),
                        "severity": severity,
                        "title": title,
                        "evidence": f"Matched a static code pattern: {match.group(0)[:100]}",
                        "recommendation": "Review manually; static pattern matches can be false positives.",
                    })
    return {"mode": "Source code / white-box static analysis", "scanned_files": scanned_files,
            "skipped_files": skipped_files[:30], "findings": findings,
            "note": "Files were read as text only. No uploaded code was executed. Pattern matches are indicators, not proof."}
