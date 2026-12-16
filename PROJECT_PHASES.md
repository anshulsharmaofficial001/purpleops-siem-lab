# PurpleOps SIEM Lab — Complete Project Roadmap & Phases

> **Goal:** Build a lightweight, industry-grade **Purple Team, Detection Engineering & DevSecOps Lab** on a local machine using Docker, simulating a multi-stage attack chain, centralized SIEM logging, Sigma detection rules, MITRE ATT&CK coverage tracking, mini-SOAR auto-response, and CI/CD security gates.

---

## Folder Structure (Target)
```text
PurpleOps_SIEM_Lab/
├── README.md                  # Project overview, architecture & resume highlights
├── PROJECT_PHASES.md          # Master phase-by-phase build tracker (this file)
├── docker-compose.yml         # Target app + log shipper + SIEM stack
├── target-app/                # Intentionally vulnerable web app + simulated secrets
├── siem/                      # SIEM config, dashboards & saved searches
├── detections/                # Vendor-neutral Sigma rules (.yml) + MITRE matrix
├── red-team/                  # Multi-stage attack scripts & purple_runner.py
├── soar/                      # Automated webhook alerting & IP/session blocker
├── playbooks/                 # Incident Response (IR) playbooks & remediation docs
└── .github/workflows/         # DevSecOps CI/CD gates (Semgrep, Trivy, Checkov)
```

---

## Phase 1: Vulnerable Enterprise Target & Infrastructure
**Objective:** Spin up a realistic, isolated target environment using Docker Compose.
- [x] Check prerequisites (Docker Desktop, Python 3.x).
- [x] Build `target-app/` (lightweight Flask/Node vulnerable web app with Nginx reverse proxy).
- [x] Add realistic vulnerabilities & misconfigurations:
  - Weak authentication / Brute-forceable login endpoint
  - Command Injection / SSRF endpoint
  - Exposed `.env` / simulated AWS/API credentials inside container
- [x] Configure structured JSON/syslog logging for Nginx, App, and Container events.
- [x] **Verification:** Target app accessible locally and generating clean logs.

---

## Phase 2: SIEM Deployment & Telemetry Pipeline
**Objective:** Deploy the SIEM (Splunk or Wazuh) and ingest all target logs into a central SOC view.
- [x] Add SIEM service to `docker-compose.yml` (Splunk Enterprise Free / Wazuh).
- [x] Configure log forwarding from `target-app` & Nginx into the SIEM.
- [x] Verify log parsing (IPs, HTTP status codes, user-agents, command execution, timestamps).
- [x] Create a **SOC Overview Dashboard** (Traffic spikes, 4xx/5xx errors, failed logins, top source IPs).
- [x] **Verification:** Live events from `target-app` visible and searchable in SIEM.

---

## Phase 3: Red vs. Blue — Multi-Stage Kill Chain, Sigma Rules & Purple Runner
**Objective:** Execute a full attack chain, measure detection gaps, write Sigma rules, and automate validation.
- [x] Build `red-team/` multi-stage attack scripts (and optionally hook in `Pentesting_lab` tools):
  1. **Initial Access / Brute Force** (`T1110` / `T1190`)
  2. **Credential / Secret Access** — reading `.env` / simulated cloud keys (`T1552`)
  3. **C2 HTTP Beaconing** — periodic callback simulation (`T1071`)
  4. **Data Exfiltration** — simulated sensitive data transfer (`T1041`)
- [x] Run baseline test (**Before Detection**) → Record **MITRE ATT&CK Coverage %**.
- [x] Write **Sigma Rules (`.yml`)** in `detections/` for all 4 stages + convert/load into SIEM.
- [x] Build `purple_runner.py` to run attacks and query SIEM API for automated **PASS / FAIL Gap Report**.
- [x] Re-run test (**After Detection**) → Verify **100% Detection Coverage**.

---

## Phase 4: Mini-SOAR, DevSecOps CI/CD & Documentation Polish
**Objective:** Automate response, shift-left security in CI/CD, and make the repo portfolio-ready.
- [x] Build `soar/` auto-responder (sends Discord/Slack/console alert + blocks attacker IP/session on critical alerts).
- [x] Add `.github/workflows/security.yml` with **Semgrep (SAST)**, **Trivy (Container/FS)**, and **Checkov (IaC)**.
- [x] Write **Incident Response Playbooks** in `playbooks/` (Triage → Containment → Eradication → Recovery).
- [x] Fix the intentional vulnerabilities in a hardened branch/config and re-run `purple_runner.py` to prove attacks are blocked.
- [x] Finalize `README.md` with Architecture Diagram, MITRE ATT&CK Scorecard, Screenshots, and Demo walkthrough.
