# SOC Incident Response Playbook — PurpleOps SIEM Lab

## 1. Brute-Force Login (`T1110` | `DET-01`)
- **Trigger:** `event="login_failed"` >= 5 within 15 minutes from a single `src_ip`.
- **Triage:** Verify whether `src_ip` is an internal admin/VPN IP or external, and check if any `login_success` followed.
- **Containment:** Block offending IP via `soar/auto_responder.py` (`/admin/block`).
- **Eradication & Recovery:** Enforce rate limiting / account lockout and rotate compromised passwords.

## 2. OS Command Injection & Secret Access (`T1190` / `T1552` | `DET-02`)
- **Trigger:** `event="command_exec"` containing shell metacharacters (`;`, `&&`, `|`, `cat`, `.env`).
- **Triage:** Inspect `input_host` payload and check if `.env` or secret files were accessed.
- **Containment:** Immediately block `src_ip` via SOAR and isolate the container if shell persistence is suspected.
- **Eradication & Recovery:** Remove `shell=True` in `target-app/app.py`, validate `host` with strict IP/hostname regex, and rotate all `.env` keys (`AWS_ACCESS_KEY_ID`, `DB_PASSWORD`, `JWT_SECRET`).

## 3. C2 HTTP Beaconing (`T1071` | `DET-03`)
- **Trigger:** `event="c2_beacon"` >= 3 callbacks from same `src_ip` / `agent_id`.
- **Triage:** Check outbound connections and process tree inside `purpleops-target`.
- **Containment:** Block C2 IP/domain and terminate rogue implant process.
- **Eradication & Recovery:** Rebuild container from clean image and verify no scheduled tasks/cron persistence remain.

## 4. Data Exfiltration (`T1041` | `DET-04`)
- **Trigger:** `event="data_exfil"` with `bytes_sent > 20`.
- **Triage:** Correlate `src_ip` with prior `DET-02` / `DET-03` events to reconstruct full kill chain.
- **Containment:** Block `src_ip`, revoke exposed credentials, and preserve `target-app/logs/app.log` as forensic evidence.
- **Lessons Learned:** Update Sigma rules and CI/CD Semgrep/Checkov gates to prevent recurrence.
