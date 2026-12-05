from datetime import datetime, timedelta
from pathlib import Path
import os
import secrets

import requests
from flask import Flask, flash, redirect, render_template, send_file, url_for, request, session
from werkzeug.security import check_password_hash, generate_password_hash

import database
from code_analyzer import analyze_source_zip
from reports import generate_html_report, generate_pdf_report
from scanner import nmap_scan, parse_ports, tcp_connect_scan, validate_target
from website_scanner import analyze_website

BASE_DIR = Path(__file__).resolve().parent
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["DEMO_MODE"] = os.environ.get("DEMO_MODE", "true").lower() == "true"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("RENDER", "") != ""
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)


ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "demo")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "demo" if app.config["DEMO_MODE"] else "")


@app.context_processor
def security_template_context():
    return {"csrf_token": csrf_token(), "current_username": session.get("username", "")}


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def require_authentication():
    return session.get("authenticated") is True


@app.before_request
def protect_application():
    if request.endpoint in {"login", "register", "static", "health"}:
        return None
    if not require_authentication():
        return redirect(url_for("login"))
    if request.method == "POST":
        submitted = request.form.get("csrf_token")
        if not submitted or not secrets.compare_digest(submitted, session.get("csrf_token", "")):
            flash("The form security token is invalid. Reload the page and try again.", "error")
            return redirect(url_for("index"))


@app.route("/", methods=["GET", "POST"])
def index():
    database.init_db()
    website_result = None
    code_result = None

    if request.method == "POST":
        if request.form.get("authorized") != "on":
            flash("Confirm that you own or are authorized to assess this target.", "error")
            return redirect(url_for("index"))

        mode = request.form.get("mode", "network")
        try:
            if mode == "website":
                website_result = analyze_website(request.form.get("website_url", ""))
                database.save_assessment(
                    session["username"], "Website", website_result["requested_url"],
                    datetime.now().isoformat(timespec="seconds"), website_result,
                    user_id=(database.get_user(session["username"]) or {}).get("id"),
                )
                flash("Passive website assessment completed.", "success")
            elif mode == "source":
                upload = request.files.get("source_zip")
                if not upload or not upload.filename:
                    raise ValueError("Choose an authorized source-code ZIP file.")
                if not upload.filename.lower().endswith(".zip"):
                    raise ValueError("Source upload must be a ZIP archive.")
                code_result = analyze_source_zip(upload)
                database.save_assessment(
                    session["username"], "Source Code", upload.filename,
                    datetime.now().isoformat(timespec="seconds"), code_result,
                    user_id=(database.get_user(session["username"]) or {}).get("id"),
                )
                flash("Source code analysis completed.", "success")
        except (ValueError, RuntimeError, TimeoutError, requests.RequestException) as exc:
            flash(str(exc), "error")

    scans = database.get_scans()
    assessment_history = database.get_assessment_history(limit=50, username=session.get("username"))
    account_history = database.get_account_history(limit=100, username=session.get("username"))
    return render_template(
        "index.html",
        scans=scans,
        website_result=website_result,
        code_result=code_result,
        assessment_history=assessment_history,
        account_history=account_history,
    )


@app.route("/scan", methods=["POST"])
def scan():
    if app.config["DEMO_MODE"]:
        flash("Network scanning is disabled in the public college demonstration. Only authorized private deployments may enable it.", "error")
        return redirect(url_for("index"))

    target = request.form.get("target", "")
    ports_text = request.form.get("ports", "5000,22,80,443")
    use_nmap = request.form.get("nmap") == "on"
    authorized = request.form.get("authorized") == "on"

    if not authorized:
        flash("Confirm that you own or are authorized to test this target.", "error")
        return redirect(url_for("index"))

    try:
        target = validate_target(target)
        ports = parse_ports(ports_text)
        started_at = datetime.now().isoformat(timespec="seconds")
        results = nmap_scan(target, ports) if use_nmap else tcp_connect_scan(target, ports)
        scan_id = database.save_scan(target, "Nmap" if use_nmap else "TCP Connect", started_at, results)
        database.save_assessment(
            session["username"], "Network Scan", target, started_at,
            {"scan_id": scan_id, "method": "Nmap" if use_nmap else "TCP Connect", "results": results},
            user_id=(database.get_user(session["username"]) or {}).get("id"),
        )
        database.save_account_history(
            session["username"], "network_scan", started_at,
            f"Completed network scan for {target}",
            user_id=(database.get_user(session["username"]) or {}).get("id"),
        )
        flash("Authorized scan completed and saved.", "success")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    except (ValueError, RuntimeError, TimeoutError) as exc:
        flash(str(exc), "error")
        return redirect(url_for("index"))


@app.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    scan_record = database.get_scan(scan_id)
    if not scan_record:
        flash("Scan not found.", "error")
        return redirect(url_for("index"))
    return render_template("report.html", scan=scan_record)


@app.route("/scan/<int:scan_id>/delete", methods=["POST"])
def delete_scan(scan_id):
    database.delete_scan(scan_id)
    flash("Scan deleted.", "success")
    return redirect(url_for("index"))


@app.route("/scan/<int:scan_id>/report/html")
def html_report(scan_id):
    scan_record = database.get_scan(scan_id)
    if not scan_record:
        return "Scan not found", 404
    path = generate_html_report(scan_record)
    return send_file(path, as_attachment=True)


@app.route("/scan/<int:scan_id>/report/pdf")
def pdf_report(scan_id):
    scan_record = database.get_scan(scan_id)
    if not scan_record:
        return "Scan not found", 404
    path = generate_pdf_report(scan_record)
    return send_file(path, as_attachment=True)


def valid_registration(username, password):
    if len(username) < 3 or len(username) > 32:
        raise ValueError("Username must contain between 3 and 32 characters.")
    if not username.replace("_", "").replace("-", "").isalnum():
        raise ValueError("Username may contain only letters, numbers, underscores and hyphens.")
    if len(password) < 10:
        raise ValueError("Password must contain at least 10 characters.")


@app.route("/login", methods=["GET", "POST"])
def login():
    if require_authentication():
        return redirect(url_for("index"))
    if request.method == "POST":
        submitted = request.form.get("csrf_token")
        if not submitted or not secrets.compare_digest(submitted, session.get("csrf_token", "")):
            flash("The form security token is invalid. Reload the page and try again.", "error")
            return render_template("login.html", csrf_token=csrf_token(), mode="login"), 403

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        database.init_db()
        user = database.get_user(username)

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["authenticated"] = True
            session["username"] = user["username"]
            session.permanent = True
            csrf_token()
            database.save_account_history(
                user["username"], "login", datetime.now().isoformat(timespec="seconds"),
                "Successful account sign-in", user_id=user["id"],
            )
            return redirect(url_for("index"))

        if (ADMIN_PASSWORD and username == ADMIN_USERNAME and
                secrets.compare_digest(password, ADMIN_PASSWORD)):
            session.clear()
            session["authenticated"] = True
            session["username"] = ADMIN_USERNAME
            session.permanent = True
            csrf_token()
            database.save_account_history(
                ADMIN_USERNAME, "login", datetime.now().isoformat(timespec="seconds"),
                "Successful administrator sign-in", user_id=None,
            )
            return redirect(url_for("index"))

        flash("Invalid username or password.", "error")
    return render_template("login.html", csrf_token=csrf_token(), mode="login")


@app.route("/register", methods=["GET", "POST"])
def register():
    if require_authentication():
        return redirect(url_for("index"))
    if request.method == "POST":
        submitted = request.form.get("csrf_token")
        if not submitted or not secrets.compare_digest(submitted, session.get("csrf_token", "")):
            flash("The form security token is invalid. Reload the page and try again.", "error")
            return render_template("login.html", csrf_token=csrf_token(), mode="register"), 403

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        try:
            valid_registration(username, password)
            if password != confirm_password:
                raise ValueError("Password confirmation does not match.")
            database.init_db()
            if database.get_user(username):
                raise ValueError("That username is already registered.")
            database.create_user(username, generate_password_hash(password), datetime.now().isoformat(timespec="seconds"))
            created_user = database.get_user(username)
            database.save_account_history(
                username, "account_created", datetime.now().isoformat(timespec="seconds"),
                "Account registered", user_id=created_user["id"] if created_user else None,
            )
            flash("Account created. Sign in with your new username and password.", "success")
            return redirect(url_for("login"))
        except ValueError as exc:
            flash(str(exc), "error")
        except Exception:
            flash("The account could not be created. Please try again.", "error")
    return render_template("login.html", csrf_token=csrf_token(), mode="register")


@app.route("/logout", methods=["POST"])
def logout():
    username = session.get("username", "")
    user = database.get_user(username) if username else None
    database.init_db()
    database.save_account_history(
        username, "logout", datetime.now().isoformat(timespec="seconds"),
        "Account signed out", user_id=user["id"] if user else None,
    )
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("login"))


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; base-uri 'self'; frame-ancestors 'none'")
    if os.environ.get("RENDER"):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.route("/health")
def health():
    return {"status": "ok", "service": "Security Assessment Console"}, 200


@app.errorhandler(404)
def not_found(_error):
    flash("The requested page could not be found.", "error")
    return redirect(url_for("login" if not require_authentication() else "index"))


@app.errorhandler(413)
def upload_too_large(_error):
    flash("The uploaded archive exceeds the 5 MB limit.", "error")
    return redirect(url_for("index"))


if __name__ == "__main__":
    database.init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
