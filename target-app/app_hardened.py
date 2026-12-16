"""Hardened CorpPortal reference implementation demonstrating secure remediation."""

import re
import subprocess
from collections import defaultdict
from time import time

HOST_PATTERN = re.compile(r"^[a-zA-Z0-9.-]{1,64}$")
FAILED_ATTEMPTS: dict[str, list[float]] = defaultdict(list)
RATE_LIMIT_MAX = 5
RATE_LIMIT_WINDOW = 60


def validate_host(host: str) -> bool:
    return bool(HOST_PATTERN.match(host))


def is_rate_limited(ip: str) -> bool:
    now = time()
    FAILED_ATTEMPTS[ip] = [t for t in FAILED_ATTEMPTS[ip] if now - t < RATE_LIMIT_WINDOW]
    return len(FAILED_ATTEMPTS[ip]) >= RATE_LIMIT_MAX


def record_failed_attempt(ip: str) -> None:
    FAILED_ATTEMPTS[ip].append(time())


try:
    from flask import Flask, jsonify, request
except ImportError:  # Allows pure-Python unit testing without Flask installed on host
    Flask = None

if Flask is not None:
    app = Flask(__name__)

    @app.route("/login", methods=["POST"])
    def login():
        src_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
        if is_rate_limited(src_ip):
            return jsonify({"error": "Too many failed attempts. Try again later."}), 429

        data = request.get_json(silent=True) or {}
        username = data.get("username", "")
        password = data.get("password", "")
        if username == "admin" and password == "PurpleOps@2026":
            FAILED_ATTEMPTS.pop(src_ip, None)
            return jsonify({"status": "authenticated"}), 200

        record_failed_attempt(src_ip)
        return jsonify({"error": "Invalid credentials"}), 401

    @app.route("/ping")
    def ping():
        host = request.args.get("host", "127.0.0.1")
        if not validate_host(host):
            return jsonify({"error": "Invalid host format"}), 400
        try:
            # Secure: shell=False with argument list prevents OS command injection
            output = subprocess.check_output(["ping", "-c", "1", host], shell=False, timeout=5)
            return jsonify({"host": host, "output": output.decode(errors="replace")}), 200
        except Exception:
            return jsonify({"error": "Ping failed"}), 500


if __name__ == "__main__" and Flask is not None:
    app.run(host="0.0.0.0", port=5001)
