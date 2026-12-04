from datetime import datetime, timedelta
from pathlib import Path
import os
import secrets

import requests
from flask import Flask, flash, redirect, render_template, send_file, url_for, request, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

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

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["60 per hour"],
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI"),
)


ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "demo")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "demo" if app.config["DEMO_MODE"] else "")


@app.context_processor
def security_template_context():
    return {"csrf_token": csrf_token()}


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
    if request.endpoint in {"login", "static"}:
        return None
    if not require_authentication():
        return redirect(url_for("login"))
    if request.method == "POST":
        submitted = request.form.get("csrf_token")
        if not submitted or not secrets.compare_digest(submitted, session.get("csrf_token", "")):
            flash("The form security token is invalid. Reload the page and try again.", "error")
            return redirect(url_for("index"))


@app.route("/", methods=["GET", "POST"])
@limiter.limit("10 per minute")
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
                flash("Passive website assessment completed.", "success")
            elif mode == "source":
                upload = request.files.get("source_zip")
                if not upload or not upload.filename:
                    raise ValueError("Choose an authorized source-code ZIP file.")
                if not upload.filename.lower().endswith(".zip"):
                    raise ValueError("Source upload must be a ZIP archive.")
                code_result = analyze_source_zip(upload)
                flash("Source code analysis completed.", "success")
        except (ValueError, RuntimeError, TimeoutError, requests.RequestException) as exc:
            flash(str(exc), "error")

    scans = database.get_scans()
    return render_template("index.html", scans=scans, website_result=website_result, code_result=code_result)


@app.route("/scan", methods=["POST"])
@limiter.limit("5 per minute")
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


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if require_authentication():
        return redirect(url_for("index"))
    if request.method == "POST":
        submitted = request.form.get("csrf_token")
        if not submitted or not secrets.compare_digest(submitted, session.get("csrf_token", "")):
            flash("The form security token is invalid. Reload the page and try again.", "error")
            return render_template("login.html", csrf_token=csrf_token()), 403
        if not ADMIN_PASSWORD:
            flash("Administrator credentials are not configured.", "error")
        elif (request.form.get("username", "") == ADMIN_USERNAME and
              secrets.compare_digest(request.form.get("password", ""), ADMIN_PASSWORD)):
            session.clear()
            session["authenticated"] = True
            session.permanent = True
            csrf_token()
            return redirect(url_for("index"))
        else:
            flash("Invalid username or password.", "error")
    return render_template("login.html", csrf_token=csrf_token())


@app.route("/logout", methods=["POST"])
@limiter.limit("10 per minute")
def logout():
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    database.init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
