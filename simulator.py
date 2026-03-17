"""
simulator.py — Attack behavior simulator
Author: Marhfour Mehdi
"""

import random
from datetime import datetime, timedelta


# ── Attack Templates ───────────────────────────────────────────────────────────
SUSPICIOUS_PROCESSES = [
    "mimikatz.exe", "psexec.exe", "nc.exe", "nmap.exe",
    "mshta.exe", "wscript.exe", "powershell.exe -enc",
]

SENSITIVE_PATHS = [
    "C:\\Windows\\System32\\lsass.exe",
    "/etc/shadow",
    "/etc/passwd",
    "C:\\Users\\Administrator\\ntds.dit",
    "/root/.ssh/authorized_keys",
]

C2_DOMAINS = [
    "evil-c2.net", "malware-cb.ru", "exfil-server.io",
    "192.168.100.200", "10.10.10.99",
]

USERNAMES = ["admin", "root", "user", "test", "guest", "mehdi", "administrator"]
SOURCE_IPS = [
    "192.168.1.100", "10.0.0.50", "172.16.0.10",
    "203.0.113.10",  "198.51.100.5",
]


def _ts(offset_seconds=0):
    """Return a formatted timestamp offset from now."""
    t = datetime.now() + timedelta(seconds=offset_seconds)
    return t.strftime("%b %d %H:%M:%S")


# ── Simulation Functions ───────────────────────────────────────────────────────
def simulate_brute_force(ip=None, user=None, count=6):
    """Simulate repeated failed SSH login attempts."""
    ip   = ip   or random.choice(SOURCE_IPS)
    user = user or random.choice(USERNAMES)
    events = []
    for i in range(count):
        events.append({
            "timestamp":  _ts(i),
            "host":       "endpoint-01",
            "source":     "auth",
            "event_type": "FAILED_LOGIN",
            "source_ip":  ip,
            "user":       user,
            "message":    f"Failed password for {user} from {ip} port 22",
        })
    return events


def simulate_root_attack(ip=None):
    """Simulate a direct root login attempt."""
    ip = ip or random.choice(SOURCE_IPS)
    return [{
        "timestamp":  _ts(),
        "host":       "endpoint-01",
        "source":     "auth",
        "event_type": "ROOT_ATTEMPT",
        "source_ip":  ip,
        "user":       "root",
        "message":    f"Failed password for root from {ip} port 22",
    }]


def simulate_process_injection(ip=None):
    """Simulate a suspicious process spawn (credential dumping)."""
    ip      = ip or random.choice(SOURCE_IPS)
    process = random.choice(SUSPICIOUS_PROCESSES)
    return [{
        "timestamp":  _ts(),
        "host":       "endpoint-01",
        "source":     "process",
        "event_type": "SUSPICIOUS_PROCESS",
        "source_ip":  ip,
        "user":       "SYSTEM",
        "message":    f"Suspicious process spawned: {process} by PID 4821",
        "process":    process,
    }]


def simulate_file_tampering(ip=None):
    """Simulate unauthorized write to a sensitive file path."""
    ip   = ip   or random.choice(SOURCE_IPS)
    path = random.choice(SENSITIVE_PATHS)
    return [{
        "timestamp":  _ts(),
        "host":       "endpoint-01",
        "source":     "filesystem",
        "event_type": "FILE_TAMPER",
        "source_ip":  ip,
        "user":       random.choice(USERNAMES),
        "message":    f"Write access to sensitive path: {path}",
        "path":       path,
    }]


def simulate_c2_beaconing(ip=None, count=8):
    """Simulate repeated outbound connections to a C2 domain."""
    ip     = ip     or random.choice(SOURCE_IPS)
    domain = random.choice(C2_DOMAINS)
    events = []
    for i in range(count):
        events.append({
            "timestamp":  _ts(i * 30),
            "host":       "endpoint-01",
            "source":     "network",
            "event_type": "C2_BEACON",
            "source_ip":  ip,
            "user":       "N/A",
            "message":    f"Outbound connection to {domain} port 443",
            "domain":     domain,
        })
    return events


def simulate_lateral_movement(ip=None):
    """Simulate successful login followed by rapid internal connections."""
    ip   = ip or random.choice(SOURCE_IPS)
    user = random.choice(USERNAMES)
    events = [{
        "timestamp":  _ts(),
        "host":       "endpoint-01",
        "source":     "auth",
        "event_type": "SUCCESS_LOGIN",
        "source_ip":  ip,
        "user":       user,
        "message":    f"Accepted password for {user} from {ip} port 22",
    }]
    for i in range(1, 5):
        target = f"10.0.0.{random.randint(1, 254)}"
        events.append({
            "timestamp":  _ts(i * 5),
            "host":       "endpoint-01",
            "source":     "network",
            "event_type": "LATERAL_MOVE",
            "source_ip":  ip,
            "user":       user,
            "message":    f"Internal connection from {ip} to {target} port 445",
            "target_ip":  target,
        })
    return events


# ── Full Scenario ──────────────────────────────────────────────────────────────
def run_full_scenario():
    """
    Run a complete multi-stage attack simulation.
    Returns all generated events in chronological order.
    """
    print("[*] Simulating multi-stage attack scenario...\n")
    events = []
    events += simulate_brute_force(ip="192.168.1.100", count=6)
    events += simulate_root_attack(ip="192.168.1.100")
    events += simulate_process_injection(ip="192.168.1.100")
    events += simulate_file_tampering(ip="192.168.1.100")
    events += simulate_c2_beaconing(ip="192.168.1.100", count=8)
    events += simulate_lateral_movement(ip="192.168.1.100")
    events.sort(key=lambda e: e["timestamp"])
    print(f"[*] Generated {len(events)} attack events across 5 attack stages\n")
    return events


if __name__ == "__main__":
    events = run_full_scenario()
    for e in events:
        print(f"[{e['event_type']}] {e['timestamp']} — {e['message']}")