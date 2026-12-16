"""Mini-SOAR Auto-Responder: polls Splunk for critical alerts and blocks attacker IPs."""

import argparse
import base64
import json
import os
import ssl
import urllib.parse
import urllib.request
from datetime import datetime, timezone

SPLUNK_URL = os.environ.get("SPLUNK_URL", "https://localhost:8089")
SPLUNK_USER = os.environ.get("SPLUNK_USER", "admin")
SPLUNK_PASS = os.environ.get("SPLUNK_PASS", "PurpleOpsAdmin@2026")
TARGET_URL = os.environ.get("TARGET_URL", "http://localhost:5000")
INCIDENT_LOG = os.environ.get("INCIDENT_LOG", "soar/incidents.log")

CRITICAL_SPL = (
    'search index=main (event="command_exec" OR event="data_exfil" OR event="c2_beacon") '
    'earliest=-15m | stats count by src_ip, event'
)


def query_splunk(spl: str) -> list[dict]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    creds = base64.b64encode(f"{SPLUNK_USER}:{SPLUNK_PASS}".encode()).decode()
    body = urllib.parse.urlencode({"search": spl, "output_mode": "json"}).encode()
    req = urllib.request.Request(
        f"{SPLUNK_URL}/services/search/jobs/export",
        data=body,
        method="POST",
        headers={"Authorization": f"Basic {creds}"},
    )
    results = []
    with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
        for line in resp.read().decode(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if "result" in obj:
                results.append(obj["result"])
    return results


def block_attacker_ip(ip: str, reason_events: list[str]):
    payload = json.dumps({"ip": ip}).encode()
    req = urllib.request.Request(
        f"{TARGET_URL}/admin/block",
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        resp_body = resp.read().decode(errors="replace")

    incident = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "IP_BLOCKED",
        "attacker_ip": ip,
        "triggers": sorted(set(reason_events)),
        "target_response": json.loads(resp_body),
    }
    os.makedirs(os.path.dirname(INCIDENT_LOG), exist_ok=True)
    with open(INCIDENT_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(incident) + "\n")
    print(f"[SOAR] Blocked {ip} | Triggers: {incident['triggers']}")


def run_soar():
    print("[SOAR] Querying Splunk for critical threat events...")
    rows = query_splunk(CRITICAL_SPL)
    if not rows:
        print("[SOAR] No critical threat IPs found.")
        return

    by_ip: dict[str, list[str]] = {}
    for row in rows:
        ip = row.get("src_ip")
        ev = row.get("event")
        if ip and ev:
            by_ip.setdefault(ip, []).append(ev)

    for ip, events in by_ip.items():
        block_attacker_ip(ip, events)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PurpleOps Mini-SOAR Auto-Responder")
    parser.add_argument("--target", default=TARGET_URL)
    args = parser.parse_args()
    TARGET_URL = args.target
    run_soar()
