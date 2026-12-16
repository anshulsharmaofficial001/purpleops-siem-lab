# MITRE ATT&CK Coverage Matrix

| Stage | Technique ID | Tactic | Attack Simulation | Sigma Rule | Splunk Detection | Baseline | Post-Rule (Verified) |
|---|---|---|---|---|---|---|---|
| 1 | `T1110` | Credential Access | Brute-force `/login` (8 failed attempts) | [brute_force_login.yml](sigma/brute_force_login.yml) | `DET-01` | Missed (0%) | **PASS — Detected (hits=1)** |
| 2 | `T1190` / `T1552` | Initial Access / Cred Access | OS Command Injection on `/ping` reading `.env` | [command_injection_env_access.yml](sigma/command_injection_env_access.yml) | `DET-02` | Missed (0%) | **PASS — Detected (hits=5)** |
| 3 | `T1071` | Command & Control | Periodic HTTP `/beacon` callbacks | [c2_http_beaconing.yml](sigma/c2_http_beaconing.yml) | `DET-03` | Missed (0%) | **PASS — Detected (hits=1)** |
| 4 | `T1041` | Exfiltration | Outbound `POST /exfil` secret bundle (86 bytes) | [data_exfiltration.yml](sigma/data_exfiltration.yml) | `DET-04` | Missed (0%) | **PASS — Detected (hits=1)** |

**Overall Detection Coverage:** `0/4 (0.0%)` → **`4/4 (100.0%)`**
