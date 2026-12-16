# PurpleOps SIEM Lab — Final Purple Team Assessment Report

**Author:** Anshul Sharma  
**Environment:** Isolated Docker Lab (`purpleops-target` + `purpleops-splunk`)  
**Scope:** End-to-end Adversary Emulation, SIEM Log Onboarding, Sigma Detection Engineering, Automated SOAR Containment, and DevSecOps CI/CD Gates.

---

## 1. Executive Summary
A multi-stage adversary emulation exercise was executed against the containerized `CorpPortal` web application (`http://localhost:5000`) from simulated attacker IP `185.220.101.42`.
- **Baseline Visibility:** Before log onboarding and detection engineering, SIEM coverage was **0/4 (0.0%)**.
- **Post-Detection Engineering:** After onboarding structured JSON logs into Splunk (`_json` sourcetype) and implementing 4 MITRE ATT&CK-mapped detections (`DET-01` through `DET-04`), coverage reached **4/4 (100.0%)**.
- **Automated SOAR Containment:** `soar/auto_responder.py` queried Splunk's REST API (`:8089`), identified `185.220.101.42` across critical alerts (`c2_beacon`, `command_exec`, `data_exfil`), and automatically blocked the IP on the target firewall — verified by **HTTP 403 (`Access denied by SOAR firewall`)**.

---

## 2. Attack Chain & Detection Results

| ID | MITRE ATT&CK | Attack Stage | Observed Attack Result | SIEM Detection Result |
|---|---|---|---|---|
| `DET-01` | `T1110` | Brute-Force Login (8 attempts on `/login`) | 8 × `HTTP 401` | **PASS (DETECTED, hits=1)** |
| `DET-02` | `T1190`, `T1552` | OS Command Injection on `/ping` (`127.0.0.1; cat .env`) | `HTTP 200`, `.env` secrets exposed | **PASS (DETECTED, hits=5)** |
| `DET-03` | `T1071` | C2 HTTP Beaconing (5 callbacks to `/beacon`) | 5 × `HTTP 200` | **PASS (DETECTED, hits=1)** |
| `DET-04` | `T1041` | Data Exfiltration (`POST /exfil`, 86 bytes) | `HTTP 200` (`received_bytes: 86`) | **PASS (DETECTED, hits=1)** |

---

## 3. Automated SOAR Response Evidence
- **Trigger Query:** `search index=main (event="command_exec" OR event="data_exfil" OR event="c2_beacon") earliest=-15m | stats count by src_ip, event`
- **Action Taken:** `POST /admin/block` with `{"ip": "185.220.101.42"}`
- **Incident Log:** Recorded in `soar/incidents.log`
- **Verification:** Subsequent request from `185.220.101.42` to `http://localhost:5000/` returned **`403 {"error":"Access denied by SOAR firewall"}`**.

---

## 4. Remediation & Shift-Left Controls
1. **Code Fix (`target-app/app.py`):** Remove `shell=True` from `subprocess.check_output`, enforce strict IP/hostname validation, add rate limiting on `/login`, and remove `.env` secrets from container layers.
2. **DevSecOps CI/CD (`.github/workflows/security.yml`):** Automated **Semgrep (SAST)**, **Checkov (Dockerfile/IaC)**, and **Trivy (Filesystem/Container)** checks on every push/PR.
3. **SOC Playbooks (`playbooks/incident_response_playbook.md`):** Standardized Triage → Containment → Eradication → Recovery procedures for all 4 alert classes.
