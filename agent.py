"""
agent.py — EDR endpoint monitoring agent
Author: Marhfour Mehdi
"""

from collections import defaultdict

# ── Detection Thresholds ───────────────────────────────────────────────────────
THRESHOLDS = {
    "FAILED_LOGIN":      5,
    "ROOT_ATTEMPT":      1,
    "SUSPICIOUS_PROCESS":1,
    "FILE_TAMPER":       1,
    "C2_BEACON":         3,
    "LATERAL_MOVE":      2,
    "SUCCESS_LOGIN":     1,
}

SEVERITY = {
    "BRUTE_FORCE":        "HIGH",
    "ROOT_ATTACK":        "HIGH",
    "PROCESS_INJECTION":  "HIGH",
    "FILE_TAMPERING":     "HIGH",
    "C2_BEACONING":       "HIGH",
    "LATERAL_MOVEMENT":   "HIGH",
    "SUCCESSFUL_LOGIN":   "LOW",
}

DESCRIPTIONS = {
    "BRUTE_FORCE":       "Multiple failed logins from same IP — brute force attempt",
    "ROOT_ATTACK":       "Direct root login attempt — critical endpoint risk",
    "PROCESS_INJECTION": "Suspicious process spawned — possible credential dumping",
    "FILE_TAMPERING":    "Write to sensitive system path — possible data theft",
    "C2_BEACONING":      "Repeated outbound connections to known C2 — malware beacon",
    "LATERAL_MOVEMENT":  "Post-login internal scanning — lateral movement detected",
    "SUCCESSFUL_LOGIN":  "Successful authentication recorded",
}

MITRE = {
    "BRUTE_FORCE":       "T1110 — Brute Force",
    "ROOT_ATTACK":       "T1078 — Valid Accounts (root)",
    "PROCESS_INJECTION": "T1055 — Process Injection",
    "FILE_TAMPERING":    "T1003 — OS Credential Dumping",
    "C2_BEACONING":      "T1071 — Application Layer Protocol (C2)",
    "LATERAL_MOVEMENT":  "T1021 — Remote Services",
    "SUCCESSFUL_LOGIN":  "T1078 — Valid Accounts",
}


def monitor(events):
    """
    Monitor endpoint events and generate EDR alerts.
    Returns list of alert dictionaries.
    """
    counts = defaultdict(lambda: defaultdict(int))

    for e in events:
        ip = e.get("source_ip", "N/A")
        counts[e["event_type"]][ip] += 1

    alerts = []
    seen   = set()

    for e in events:
        ip         = e.get("source_ip", "N/A")
        event_type = e["event_type"]
        count      = counts[event_type][ip]
        alert_type = None

        if event_type == "FAILED_LOGIN" and count >= THRESHOLDS["FAILED_LOGIN"]:
            alert_type = "BRUTE_FORCE"
        elif event_type == "ROOT_ATTEMPT" and count >= THRESHOLDS["ROOT_ATTEMPT"]:
            alert_type = "ROOT_ATTACK"
        elif event_type == "SUSPICIOUS_PROCESS" and count >= THRESHOLDS["SUSPICIOUS_PROCESS"]:
            alert_type = "PROCESS_INJECTION"
        elif event_type == "FILE_TAMPER" and count >= THRESHOLDS["FILE_TAMPER"]:
            alert_type = "FILE_TAMPERING"
        elif event_type == "C2_BEACON" and count >= THRESHOLDS["C2_BEACON"]:
            alert_type = "C2_BEACONING"
        elif event_type == "LATERAL_MOVE" and count >= THRESHOLDS["LATERAL_MOVE"]:
            alert_type = "LATERAL_MOVEMENT"
        elif event_type == "SUCCESS_LOGIN":
            alert_type = "SUCCESSFUL_LOGIN"

        if alert_type:
            key = (alert_type, ip)
            if key not in seen:
                seen.add(key)
                alerts.append({
                    "Alert":       alert_type,
                    "Severity":    SEVERITY.get(alert_type, "LOW"),
                    "Source_IP":   ip,
                    "User":        e.get("user", "N/A"),
                    "Count":       count,
                    "Description": DESCRIPTIONS.get(alert_type, ""),
                    "MITRE":       MITRE.get(alert_type, "N/A"),
                    "Timestamp":   e.get("timestamp", "N/A"),
                    "Host":        e.get("host", "N/A"),
                    "Source":      e.get("source", "N/A"),
                })

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    alerts.sort(key=lambda a: order.get(a["Severity"], 99))
    return alerts