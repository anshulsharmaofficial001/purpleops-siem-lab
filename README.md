# PurpleOps SIEM Lab — Enterprise Purple Team, Detection Engineering & DevSecOps Platform

![Role](https://img.shields.io/badge/Focus-Purple%20Team%20%7C%20SOC%20%7C%20DevSecOps-blueviolet)
![SIEM](https://img.shields.io/badge/SIEM-Splunk%20Enterprise-000000?logo=splunk)
![Detection](https://img.shields.io/badge/Detections-Sigma%20%2B%20SPL%20(100%25)-2ecc71)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-5%20Techniques%20Covered-red)
![SOAR](https://img.shields.io/badge/SOAR-Automated%20IP%20Blocking-orange)

An end-to-end **Purple Team & Detection Engineering Lab** that simulates a realistic 4-stage enterprise kill chain against a containerized web service, ingests structured JSON telemetry into **Splunk SIEM**, validates vendor-neutral **Sigma** detection rules via an automated **Purple Runner**, triggers **SOAR** containment (`HTTP 403`), and enforces **Shift-Left DevSecOps** gates + hardened code remediation.

---

## Architecture

```mermaid
flowchart LR
    A["Red Team Kill Chain<br/>(T1110, T1190, T1552, T1071, T1041)"] -->|Attacks| B["CorpPortal Target App<br/>(Flask + JSON Telemetry)"]
    B -->|Structured Logs| C["Splunk Enterprise SIEM<br/>(:8001 UI / :8089 API)"]
    C -->|Sigma + SPL Rules| D["Purple Runner<br/>(0% -> 100% Gap Report)"]
    C -->|Critical Alerts| E["Mini-SOAR Responder<br/>(Auto IP Block -> HTTP 403)"]
    F["GitHub Actions CI/CD<br/>(Semgrep, Checkov, Trivy)"] -->|Shift-Left Gates| B
```

---

## Measurable Impact (Observed Results)

| Metric | Baseline (Before) | Post-Engineering (After) | Evidence |
|---|---|---|---|
| **MITRE ATT&CK Coverage** | `0/4 (0.0%)` | **`4/4 (100.0%)`** | [gap_report.json](reports/gap_report.json) |
| **Automated Containment** | Manual / Unblocked (`HTTP 200`) | **SOAR Blocked (`HTTP 403`)** | [auto_responder.py](soar/auto_responder.py) |
| **Hardened Remediation** | Vulnerable (`shell=True`, no rate limit) | **Blocked (`HTTP 400` / `429`)** | [app_hardened.py](target-app/app_hardened.py) |

---

## Repository Components

| Area | Files | Description |
|---|---|---|
| **Target & Remediation** | [app.py](target-app/app.py), [app_hardened.py](target-app/app_hardened.py), [Dockerfile](target-app/Dockerfile) | Vulnerable lab app vs. hardened reference + JSON logging |
| **SIEM & Dashboard** | [inputs.conf](siem/inputs.conf), [props.conf](siem/props.conf), [savedsearches.conf](siem/savedsearches.conf), [purpleops_dashboard.xml](siem/purpleops_dashboard.xml) | Splunk log onboarding, scheduled alerts & Executive SOC Dashboard |
| **Detections & MITRE** | [sigma/](detections/sigma/), [mitre_matrix.md](detections/mitre_matrix.md), [mitre_navigator_layer.json](detections/mitre_navigator_layer.json) | 4 Sigma rules + ATT&CK Navigator v4.5 export layer |
| **Red Team & Validation** | [attack_chain.py](red-team/attack_chain.py), [purple_runner.py](red-team/purple_runner.py) | 4-stage kill chain + automated Splunk API gap scorer |
| **SOAR & Playbooks** | [auto_responder.py](soar/auto_responder.py), [incident_response_playbook.md](playbooks/incident_response_playbook.md) | Automated threat-IP blocking & NIST-aligned IR playbooks |
| **DevSecOps & Tests** | [security.yml](.github/workflows/security.yml), [test_security_controls.py](tests/test_security_controls.py) | Semgrep, Checkov & Trivy CI gates + unit security tests |
| **Assessment Report** | [PurpleOps_Final_Report.md](reports/PurpleOps_Final_Report.md) | Full Purple Team assessment report & remediation summary |

---

## Quick Start

```powershell
# 1. Start Target App & Splunk SIEM
docker compose up -d

# 2. Run Multi-Stage Attack & Validate 4/4 Splunk Detections
python red-team/purple_runner.py --wait 10 --out reports/gap_report.json

# 3. Trigger Automated SOAR IP Containment
python soar/auto_responder.py

# 4. Run Hardened Security Control Tests
python tests/test_security_controls.py
```


---

## Author
**Anshul Sharma** — Ethical Hacker · Penetration Tester · SOC Analyst | Jaipur, Rajasthan, India  
🌐 [Official Portfolio](https://anshulsharmaofficial001.github.io/) · 👤 [Profile](https://anshulsharmaofficial001.github.io/about-anshul-sharma.html) · 📝 [PurpleOps write-up](https://anshulsharmaofficial001.github.io/purpleops-siem-lab.html) · ✍️ [DEV.to](https://dev.to/anshulsharmaofficial) · 📄 [Resume](https://anshulsharmaofficial001.github.io/resume.html) · 💼 [LinkedIn](https://www.linkedin.com/in/anshulsharma-7461873a1) · 🛡️ [TryHackMe](https://tryhackme.com/p/anshulsharma5486)
