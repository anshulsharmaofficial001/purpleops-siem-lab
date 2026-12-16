import json
import os
import subprocess
from datetime import datetime, timezone
from flask import Flask, jsonify, request

app = Flask(__name__)

LOG_FILE = os.environ.get("LOG_FILE", "/app/logs/app.log")
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

BLOCKED_IPS = set()


def log_event(event_type: str, severity: str = "info", **extra):
    """Write structured JSON telemetry for SIEM ingestion."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service": "corp-portal",
        "event": event_type,
        "severity": severity,
        "src_ip": request.headers.get("X-Forwarded-For", request.remote_addr),
        "method": request.method,
        "path": request.path,
        "user_agent": request.headers.get("User-Agent", ""),
        **extra,
    }
    line = json.dumps(entry)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")
    print(line, flush=True)


@app.before_request
def enforce_blocklist():
    src_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    if src_ip in BLOCKED_IPS and not request.path.startswith("/admin"):
        log_event("blocked_request", severity="high", reason="soar_ip_block")
        return jsonify({"error": "Access denied by SOAR firewall"}), 403


@app.route("/")
def index():
    log_event("page_view", status=200)
    return jsonify({
        "app": "CorpPortal v1.0",
        "status": "running",
        "endpoints": ["/login", "/ping?host=127.0.0.1", "/beacon", "/exfil"],
    })


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    if username == "admin" and password == "PurpleOps@2026":
        log_event("login_success", severity="info", username=username, status=200)
        return jsonify({"status": "authenticated", "user": username}), 200

    log_event("login_failed", severity="medium", username=username, status=401)
    return jsonify({"error": "Invalid credentials"}), 401


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    log_event("command_exec", severity="high", input_host=host)
    try:
        # Intentionally vulnerable to OS command injection for lab testing
        output = subprocess.check_output(
            f"ping -c 1 {host}", shell=True, stderr=subprocess.STDOUT, timeout=5
        )
        return jsonify({"host": host, "output": output.decode(errors="replace")}), 200
    except subprocess.CalledProcessError as e:
        return jsonify({"host": host, "error": e.output.decode(errors="replace")}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/beacon", methods=["GET", "POST"])
def beacon():
    agent_id = request.headers.get("X-Agent-ID", "unknown")
    log_event("c2_beacon", severity="high", agent_id=agent_id, status=200)
    return jsonify({"task": "sleep 5", "agent_id": agent_id}), 200


@app.route("/exfil", methods=["POST"])
def exfil():
    payload = request.get_data(as_text=True)
    log_event("data_exfil", severity="critical", bytes_sent=len(payload), status=200)
    return jsonify({"received_bytes": len(payload)}), 200


@app.route("/admin/block", methods=["POST"])
def block_ip():
    data = request.get_json(silent=True) or {}
    ip = data.get("ip")
    if not ip:
        return jsonify({"error": "ip required"}), 400
    BLOCKED_IPS.add(ip)
    log_event("soar_ip_blocked", severity="info", blocked_ip=ip)
    return jsonify({"blocked": sorted(BLOCKED_IPS)}), 200


@app.route("/admin/unblock", methods=["POST"])
def unblock_ip():
    data = request.get_json(silent=True) or {}
    ip = data.get("ip")
    if ip == "all":
        BLOCKED_IPS.clear()
    elif ip in BLOCKED_IPS:
        BLOCKED_IPS.remove(ip)
    return jsonify({"blocked": sorted(BLOCKED_IPS)}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
