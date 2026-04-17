import json
import os
import re
import sys
import uuid
from datetime import datetime
from typing import Any, Dict

from flask import Flask, abort, jsonify, redirect, render_template, request, send_file, url_for
from flask_socketio import SocketIO, emit, join_room

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from config import OUTPUT_DIR, WORDLIST_PATH, setup_logging
from modules import CredentialCheck, EmailHarvester, GitHubRecon, PortScanner, SubdomainEnum, ThreatScore, WhoisDNS
from report.report_generator import ReportGenerator

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["SECRET_KEY"] = "osint-recon-secret"
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")
setup_logging()

SCAN_RESULTS: Dict[str, Dict[str, Any]] = {}


def _resolve_report_path(path_value: str) -> str:
    if not path_value:
        return ""
    if os.path.isabs(path_value):
        return path_value
    return os.path.abspath(os.path.join(BASE_DIR, path_value))


def _is_valid_domain(domain: str) -> bool:
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,}$"
    return bool(re.match(pattern, domain))


def _emit_progress(scan_id: str, step: int, total: int, message: str) -> None:
    percent = int((step / total) * 100)
    payload = {
        "scan_id": scan_id,
        "step": step,
        "total": total,
        "percent": percent,
        "message": message,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
    }
    socketio.emit("scan_progress", payload, room=scan_id)
    SCAN_RESULTS[scan_id]["progress"] = payload


def _scan_worker(scan_id: str, domain: str) -> None:
    total_steps = 7
    result_bundle: Dict[str, Any] = {}

    try:
        _emit_progress(scan_id, 0, total_steps, "Initializing scan")

        _emit_progress(scan_id, 1, total_steps, "Running WHOIS and DNS intelligence")
        result_bundle["whois_dns"] = WhoisDNS().run(domain)

        _emit_progress(scan_id, 2, total_steps, "Enumerating subdomains")
        result_bundle["subdomain_enum"] = SubdomainEnum().run(domain, WORDLIST_PATH)

        _emit_progress(scan_id, 3, total_steps, "Harvesting public emails")
        result_bundle["email_harvester"] = EmailHarvester().run(domain)

        _emit_progress(scan_id, 4, total_steps, "Checking credential exposure")
        emails = result_bundle.get("email_harvester", {}).get("emails", [])
        page_hits = result_bundle.get("email_harvester", {}).get("email_occurrences", {})
        result_bundle["credential_check"] = CredentialCheck().run(emails, page_hits)

        _emit_progress(scan_id, 5, total_steps, "Analyzing network exposure")
        result_bundle["port_scanner"] = PortScanner().run(domain)

        _emit_progress(scan_id, 6, total_steps, "Running GitHub intelligence")
        result_bundle["github"] = GitHubRecon().run(domain)

        _emit_progress(scan_id, 7, total_steps, "Computing threat score")
        threat_data = ThreatScore().run(result_bundle)
        result_bundle["threat_score"] = threat_data

        report_paths = ReportGenerator(output_dir=OUTPUT_DIR).run(domain, result_bundle, threat_data)

        SCAN_RESULTS[scan_id].update(
            {
                "status": "completed",
                "domain": domain,
                "results": result_bundle,
                "report": report_paths,
                "completed_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
        )

        socketio.emit("scan_complete", {"scan_id": scan_id}, room=scan_id)
    except Exception as exc:
        SCAN_RESULTS[scan_id].update({"status": "failed", "error": str(exc)})
        socketio.emit("scan_failed", {"scan_id": scan_id, "error": str(exc)}, room=scan_id)


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    domain = request.form.get("domain", "").strip().lower()
    if not _is_valid_domain(domain):
        return render_template("index.html", error="Invalid domain format."), 400

    scan_id = str(uuid.uuid4())
    SCAN_RESULTS[scan_id] = {
        "status": "running",
        "domain": domain,
        "results": {},
        "report": {},
        "progress": {"percent": 0, "message": "Queued"},
    }

    socketio.start_background_task(_scan_worker, scan_id, domain)
    return redirect(url_for("results", scan_id=scan_id))


@app.route("/results/<scan_id>", methods=["GET"])
def results(scan_id: str):
    scan_data = SCAN_RESULTS.get(scan_id)
    if not scan_data:
        abort(404)
    return render_template("result.html", scan_id=scan_id, scan_data=scan_data)


@app.route("/download/pdf/<scan_id>", methods=["GET"])
def download_pdf(scan_id: str):
    scan_data = SCAN_RESULTS.get(scan_id)
    if not scan_data or scan_data.get("status") != "completed":
        abort(404)

    pdf_path = _resolve_report_path(scan_data.get("report", {}).get("pdf_path", ""))
    if not pdf_path or not os.path.exists(pdf_path):
        abort(404)

    return send_file(pdf_path, as_attachment=True)


@app.route("/download/json/<scan_id>", methods=["GET"])
def download_json(scan_id: str):
    scan_data = SCAN_RESULTS.get(scan_id)
    if not scan_data:
        abort(404)

    return app.response_class(
        response=json.dumps(scan_data, indent=2),
        status=200,
        mimetype="application/json",
    )


@app.route("/report/html/<scan_id>", methods=["GET"])
def report_html(scan_id: str):
    scan_data = SCAN_RESULTS.get(scan_id)
    if not scan_data or scan_data.get("status") != "completed":
        abort(404)

    html_path = _resolve_report_path(scan_data.get("report", {}).get("html_path", ""))
    if not html_path or not os.path.exists(html_path):
        abort(404)

    return send_file(html_path)


@socketio.on("join")
def on_join(data):
    scan_id = data.get("scan_id")
    if scan_id and scan_id in SCAN_RESULTS:
        join_room(scan_id)
        emit("scan_progress", SCAN_RESULTS[scan_id].get("progress", {}))


if __name__ == "__main__":
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    socketio.run(app, host="0.0.0.0", port=5000, debug=False)
