"""Automated Purple Team Exercise Runner: runs attacks & validates Splunk detections."""

import argparse
import base64
import json
import os
import ssl
import time
import urllib.parse
import urllib.request

from attack_chain import run_attack_chain

SPLUNK_URL = os.environ.get("SPLUNK_URL", "https://localhost:8089")
SPLUNK_USER = os.environ.get("SPLUNK_USER", "admin")
SPLUNK_PASS = os.environ.get("SPLUNK_PASS", "PurpleOpsAdmin@2026")

DETECTIONS = [
    {
        "id": "DET-01",
        "name": "Brute Force Login Attempt",
        "mitre": "T1110",
        "spl": 'search index=main event="login_failed" earliest=-15m | stats count by src_ip | where count >= 5',
    },
    {
        "id": "DET-02",
        "name": "OS Command Injection & Secret Access",
        "mitre": "T1190 / T1552",
        "spl": 'search index=main event="command_exec" earliest=-15m | where like(input_host, "%;%") OR like(input_host, "%cat%") OR like(input_host, "%.env%")',
    },
    {
        "id": "DET-03",
        "name": "C2 HTTP Beaconing Pattern",
        "mitre": "T1071",
        "spl": 'search index=main event="c2_beacon" earliest=-15m | stats count by src_ip, agent_id | where count >= 3',
    },
    {
        "id": "DET-04",
        "name": "Data Exfiltration Spike",
        "mitre": "T1041",
        "spl": 'search index=main event="data_exfil" earliest=-15m | stats sum(bytes_sent) as total_bytes by src_ip | where total_bytes > 20',
    },
]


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


def main(target_url: str, attacker_ip: str, wait_sec: int, output_path: str):
    print("=== PurpleOps Automated Purple Team Exercise ===")
    run_attack_chain(target_url, attacker_ip)

    print(f"\n[*] Waiting {wait_sec}s for Splunk log indexing...")
    time.sleep(wait_sec)

    report_rows = []
    detected_count = 0

    print("\n=== SIEM Detection Validation ===")
    for det in DETECTIONS:
        try:
            hits = query_splunk(det["spl"])
            passed = len(hits) > 0
        except Exception as e:
            hits = []
            passed = False
            print(f"  [!] Query error for {det['id']}: {e}")

        status = "PASS (DETECTED)" if passed else "FAIL (MISSED)"
        if passed:
            detected_count += 1
        print(f"  [{det['id']}] {det['mitre']:13s} | {det['name']:38s} | {status} (hits={len(hits)})")
        report_rows.append({
            "id": det["id"],
            "mitre": det["mitre"],
            "name": det["name"],
            "status": "DETECTED" if passed else "MISSED",
            "hits": len(hits),
        })

    coverage = round((detected_count / len(DETECTIONS)) * 100, 1)
    print(f"\n=== Coverage Summary: {detected_count}/{len(DETECTIONS)} ({coverage}%) ===")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump({"coverage_percent": coverage, "detected": detected_count, "total": len(DETECTIONS), "results": report_rows}, f, indent=2)
    print(f"[*] Gap report saved to {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Purple Team exercise & validate Splunk detections")
    parser.add_argument("--target", default="http://localhost:5000")
    parser.add_argument("--attacker-ip", default="185.220.101.42")
    parser.add_argument("--wait", type=int, default=8)
    parser.add_argument("--out", default="reports/gap_report.json")
    args = parser.parse_args()
    main(args.target, args.attacker_ip, args.wait, args.out)
