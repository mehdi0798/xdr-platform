"""
correlator.py — XDR cross-source threat correlation engine
Author: Marhfour Mehdi
"""

from collections import defaultdict

# ── Correlation Rules ──────────────────────────────────────────────────────────
# Each rule defines a multi-stage attack pattern.
# If all stages are detected from the same source IP → escalate to XDR alert.

CORRELATION_RULES = [
    {
        "name":        "FULL_COMPROMISE",
        "severity":    "CRITICAL",
        "stages":      ["BRUTE_FORCE", "PROCESS_INJECTION", "C2_BEACONING"],
        "description": "Full compromise chain: brute force → process injection → C2 beacon",
        "mitre":       "T1110 → T1055 → T1071 — Multi-stage intrusion",
    },
    {
        "name":        "CREDENTIAL_THEFT",
        "severity":    "CRITICAL",
        "stages":      ["BRUTE_FORCE", "FILE_TAMPERING"],
        "description": "Credential theft: brute force entry followed by sensitive file access",
        "mitre":       "T1110 → T1003 — Credential access chain",
    },
    {
        "name":        "LATERAL_INTRUSION",
        "severity":    "HIGH",
        "stages":      ["SUCCESSFUL_LOGIN", "LATERAL_MOVEMENT"],
        "description": "Lateral movement: successful auth followed by internal scanning",
        "mitre":       "T1078 → T1021 — Lateral movement chain",
    },
    {
        "name":        "ROOT_PERSISTENCE",
        "severity":    "CRITICAL",
        "stages":      ["ROOT_ATTACK", "FILE_TAMPERING"],
        "description": "Root persistence attempt: root login followed by system file tampering",
        "mitre":       "T1078 → T1003 — Privilege escalation chain",
    },
    {
        "name":        "C2_EXFILTRATION",
        "severity":    "HIGH",
        "stages":      ["C2_BEACONING", "LATERAL_MOVEMENT"],
        "description": "C2 with lateral spread: beaconing combined with internal movement",
        "mitre":       "T1071 → T1021 — C2 and exfiltration chain",
    },
]


def correlate(edr_alerts):
    """
    Correlate EDR alerts across sources to detect multi-stage attack chains.
    Returns list of XDR correlation alerts.
    """
    # Group alerts by source IP
    ip_alerts = defaultdict(set)
    ip_data   = defaultdict(list)

    for alert in edr_alerts:
        ip = alert.get("Source_IP", "N/A")
        ip_alerts[ip].add(alert["Alert"])
        ip_data[ip].append(alert)

    xdr_alerts = []
    seen       = set()

    for ip, alert_types in ip_alerts.items():
        for rule in CORRELATION_RULES:
            # Check if all stages of the rule are present for this IP
            if all(stage in alert_types for stage in rule["stages"]):
                key = (rule["name"], ip)
                if key not in seen:
                    seen.add(key)

                    # Pull timestamps from matched alerts
                    matched = [
                        a for a in ip_data[ip]
                        if a["Alert"] in rule["stages"]
                    ]
                    timestamps = [a["Timestamp"] for a in matched]
                    users      = list({a["User"] for a in matched})
                    hosts      = list({a["Host"] for a in matched})

                    xdr_alerts.append({
                        "XDR_Alert":   rule["name"],
                        "Severity":    rule["severity"],
                        "Source_IP":   ip,
                        "Stages":      " → ".join(rule["stages"]),
                        "Users":       ", ".join(users),
                        "Hosts":       ", ".join(hosts),
                        "Description": rule["description"],
                        "MITRE_Chain": rule["mitre"],
                        "Timestamps":  " | ".join(timestamps),
                        "Stage_Count": len(rule["stages"]),
                    })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    xdr_alerts.sort(key=lambda a: order.get(a["Severity"], 99))
    return xdr_alerts