import ipaddress
import os
import socket
from urllib.parse import urljoin, urlparse

import requests

MAX_BODY = 1_000_000
TIMEOUT = 10
REDIRECT_CODES = {301, 302, 303, 307, 308}


def _validate_public_host(host):
    allowlist_text = os.environ.get("ALLOWED_ASSESSMENT_HOSTS", "")
    if allowlist_text:
        allowed_hosts = {item.strip().lower().removesuffix(".") for item in allowlist_text.split(",") if item.strip()}
        normalized_host = host.lower().removesuffix(".")
        if normalized_host not in allowed_hosts:
            raise ValueError("The requested website is not in the approved assessment host allowlist.")
    try:
        ip = ipaddress.ip_address(host)
        addresses = [ip]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            addresses = list({ipaddress.ip_address(info[4][0]) for info in infos})
        except socket.gaierror:
            raise ValueError("The domain could not be resolved.")
    if not addresses:
        raise ValueError("The domain did not resolve to an IP address.")
    if any(not addr.is_global or addr.is_loopback or addr.is_link_local or addr.is_private or addr.is_reserved for addr in addresses):
        raise ValueError("Public website mode cannot access localhost, private, link-local, cloud-metadata or reserved addresses.")


def normalize_url(value):
    value = (value or "").strip()
    if not value:
        raise ValueError("Enter a website URL, such as https://example.com.")
    if "://" not in value:
        value = "https://" + value
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid http:// or https:// website URL.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not accepted.")
    if parsed.port not in (None, 80, 443):
        raise ValueError("Custom ports are not supported in public website mode.")
    _validate_public_host(parsed.hostname)
    return value


def _safe_get(url):
    current = url
    history = []
    for _ in range(6):
        parsed = urlparse(current)
        _validate_public_host(parsed.hostname)
        response = requests.get(current, timeout=TIMEOUT, allow_redirects=False, stream=True,
                                 headers={"User-Agent": "EducationalWebsiteSecurityAssessment/1.0"})
        history.append({"url": current, "status": response.status_code})
        if response.status_code in REDIRECT_CODES:
            location = response.headers.get("Location")
            response.close()
            if not location:
                raise ValueError("The website returned a redirect without a destination.")
            current = urljoin(current, location)
            next_parsed = urlparse(current)
            if next_parsed.scheme not in ("http", "https") or not next_parsed.hostname:
                raise ValueError("The website redirected to an unsupported destination.")
            _validate_public_host(next_parsed.hostname)
            continue
        content = response.raw.read(MAX_BODY + 1, decode_content=True)
        headers = dict(response.headers)
        status = response.status_code
        final_url = response.url or current
        response.close()
        truncated = len(content) > MAX_BODY
        if truncated:
            content = content[:MAX_BODY]
        encoding = response.encoding or "utf-8"
        try:
            body = content.decode(encoding, errors="replace")
        except LookupError:
            body = content.decode("utf-8", errors="replace")
        return final_url, status, headers, body, history, truncated
    raise ValueError("Too many redirects.")


def _finding(severity, title, evidence, recommendation):
    return {"severity": severity, "title": title, "evidence": evidence, "recommendation": recommendation}


def analyze_website(url):
    normalized = normalize_url(url)
    final_url, status, headers, body, redirects, truncated = _safe_get(normalized)
    findings = []
    header_map = {key.lower(): value for key, value in headers.items()}
    is_https = urlparse(final_url).scheme == "https"

    if not is_https:
        findings.append(_finding("High", "Website uses HTTP", "Final page URL is not HTTPS.", "Enable HTTPS and redirect HTTP traffic to HTTPS."))

    required_headers = {
        "strict-transport-security": ("Medium", "HSTS header is missing", "Enable Strict-Transport-Security after confirming HTTPS works."),
        "content-security-policy": ("Medium", "Content Security Policy is missing", "Define a restrictive Content-Security-Policy."),
        "x-content-type-options": ("Low", "X-Content-Type-Options is missing", "Set X-Content-Type-Options: nosniff."),
        "referrer-policy": ("Low", "Referrer-Policy is missing", "Set a suitable Referrer-Policy."),
        "permissions-policy": ("Low", "Permissions-Policy is missing", "Restrict unnecessary browser features."),
    }
    for header, (severity, title, recommendation) in required_headers.items():
        if header not in header_map and (header != "strict-transport-security" or is_https):
            findings.append(_finding(severity, title, f"Response did not include {header}.", recommendation))

    if "server" in header_map:
        findings.append(_finding("Info", "Server header is exposed", f"Server: {header_map['server']}", "Minimize unnecessary server/version disclosure."))

    for key, value in headers.items():
        if key.lower() != "set-cookie":
            continue
        lower = value.lower()
        missing = []
        if is_https and "secure" not in lower:
            missing.append("Secure")
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            findings.append(_finding("Medium", "Cookie security attributes may be incomplete", f"Set-Cookie lacks: {', '.join(missing)}.", "Set appropriate Secure, HttpOnly and SameSite attributes for session cookies."))

    if "http://" in body.lower() and is_https:
        findings.append(_finding("Low", "Possible mixed-content references", "The HTML contains an http:// reference.", "Review resources and load them over HTTPS."))

    if truncated:
        findings.append(_finding("Info", "Response body was truncated", f"Only the first {MAX_BODY} bytes were inspected.", "Treat page observations as partial."))

    if not findings:
        findings.append(_finding("Info", "No configured checks triggered", "The limited passive checks did not identify listed conditions.", "This does not establish that the website is secure."))

    return {"mode": "Website / black-box passive assessment", "requested_url": normalized,
            "final_url": final_url, "http_status": status, "https": is_https,
            "redirects": redirects, "findings": findings, "response_headers": headers,
            "body_truncated": truncated,
            "note": "Passive HTTP inspection only. No exploitation or intrusive testing was performed."}
