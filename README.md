# XDR Platform

![Python](https://img.shields.io/badge/Python-3.8+-blue?logo=python)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![License](https://img.shields.io/badge/License-MIT-green)

A Python-based Extended Detection & Response (XDR) platform that simulates
real endpoint attack behaviors, monitors events via an EDR agent, and
correlates multi-source telemetry to detect multi-stage attack chains —
mapped to MITRE ATT&CK.

Built during cybersecurity studies at Al Akhawayn University, inspired by
real XDR workflows observed during internships at Palo Alto Networks
(Amsterdam) and Sophos (London).

## Features
- Simulates 5 real attack behaviors: brute force, root attack, process injection, file tampering, C2 beaconing, lateral movement
- EDR agent monitors endpoint events and generates per-event alerts
- XDR correlator detects multi-stage attack chains across sources
- MITRE ATT&CK technique mapping at every layer (EDR + XDR)
- CRITICAL / HIGH / MEDIUM / LOW severity classification
- Color-coded terminal dashboard
- CSV + JSON report export

## Project Structure
```
xdr-platform/
├── engine.py        # Main entry point — XDR dashboard
├── simulator.py     # Attack behavior simulator
├── agent.py         # EDR endpoint monitoring agent
├── correlator.py    # XDR cross-source correlation engine
└── requirements.txt
```

## Installation
```bash
pip install -r requirements.txt
```

## Usage
```bash
python engine.py
```

## Attack Scenarios Simulated

| Scenario | Stages | MITRE Techniques |
|----------|--------|-----------------|
| Brute force | Failed logins × 6 | T1110 |
| Root attack | Direct root attempt | T1078 |
| Process injection | Suspicious process spawn | T1055 |
| File tampering | Sensitive path write | T1003 |
| C2 beaconing | Repeated outbound connections | T1071 |
| Lateral movement | Post-login internal scanning | T1021 |

## XDR Correlation Rules

| Chain | Severity | Stages | MITRE Chain |
|-------|----------|--------|-------------|
| FULL_COMPROMISE | CRITICAL | Brute Force → Process Injection → C2 | T1110 → T1055 → T1071 |
| CREDENTIAL_THEFT | CRITICAL | Brute Force → File Tampering | T1110 → T1003 |
| ROOT_PERSISTENCE | CRITICAL | Root Attack → File Tampering | T1078 → T1003 |
| LATERAL_INTRUSION | HIGH | Successful Login → Lateral Movement | T1078 → T1021 |
| C2_EXFILTRATION | HIGH | C2 Beaconing → Lateral Movement | T1071 → T1021 |

## Disclaimer
For authorized security research and educational use only.

## Author
**Marhfour Mehdi** — github.com/mehdi0798