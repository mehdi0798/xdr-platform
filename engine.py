"""
engine.py — XDR alert engine and terminal dashboard
Author: Marhfour Mehdi
"""

import os
import argparse
import json
import pandas as pd
from datetime import datetime
from simulator import run_full_scenario
from agent import monitor
from correlator import correlate

# ── Colors ─────────────────────────────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    MAGENTA = "\033[95m"
    YELLOW  = "\033[93m"
    GREEN   = "\033[92m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"

SEV_COLOR = {
    "CRITICAL": C.MAGENTA,
    "HIGH":     C.RED,
    "MEDIUM":   C.YELLOW,
    "LOW":      C.GREEN,
}

BANNER = f"""
{C.CYAN}{C.BOLD}
 ██╗  ██╗██████╗ ██████╗     ██████╗ ██╗      █████╗ ████████╗███████╗ ██████╗ ██████╗ ███╗   ███╗
 ╚██╗██╔╝██╔══██╗██╔══██╗    ██╔══██╗██║     ██╔══██╗╚══██╔══╝██╔════╝██╔═══██╗██╔══██╗████╗ ████║
  ╚███╔╝ ██║  ██║██████╔╝    ██████╔╝██║     ███████║   ██║   █████╗  ██║   ██║██████╔╝██╔████╔██║
  ██╔██╗ ██║  ██║██╔══██╗    ██╔═══╝ ██║     ██╔══██║   ██║   ██╔══╝  ██║   ██║██╔══██╗██║╚██╔╝██║
 ██╔╝ ██╗██████╔╝██║  ██║    ██║     ███████╗██║  ██║   ██║   ██║     ╚██████╔╝██║  ██║██║ ╚═╝ ██║
 ╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝    ╚═╝     ╚══════╝╚═╝  ╚═╝   ╚═╝   ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝
{C.RESET}
{C.WHITE}  XDR Platform v1.0  |  Author: Marhfour Mehdi  |  github.com/mehdi0798{C.RESET}
{C.YELLOW}  Extended Detection & Response — For authorized security research and educational use only{C.RESET}
"""


def print_banner():
    print(BANNER)


def print_edr_section(alerts):
    """Print EDR alerts section."""
    print(f"\n{C.BOLD}{'─' * 72}{C.RESET}")
    print(f"{C.BOLD}  EDR — ENDPOINT DETECTION ALERTS{C.RESET}")
    print(f"{C.BOLD}{'─' * 72}{C.RESET}")

    if not alerts:
        print(f"{C.GREEN}  [✓] No endpoint threats detected.{C.RESET}")
        return

    for sev in ["HIGH", "MEDIUM", "LOW"]:
        count = len([a for a in alerts if a["Severity"] == sev])
        if count:
            col = SEV_COLOR.get(sev, C.WHITE)
            print(f"  {col}{sev:<8}{C.RESET} : {count} alert(s)")

    print()
    for a in alerts:
        col = SEV_COLOR.get(a["Severity"], C.WHITE)
        print(
            f"  {col}[{a['Severity']}]{C.RESET} {C.BOLD}{a['Alert']}{C.RESET}"
            f"\n  {'Source IP':<14}: {a['Source_IP']}"
            f"\n  {'User':<14}: {a['User']}"
            f"\n  {'Occurrences':<14}: {a['Count']}"
            f"\n  {'Source':<14}: {a['Source']}"
            f"\n  {'Description':<14}: {a['Description']}"
            f"\n  {'MITRE':<14}: {a['MITRE']}"
            f"\n  {'Timestamp':<14}: {a['Timestamp']}"
        )
        print(f"  {C.YELLOW}{'─' * 55}{C.RESET}")


def print_xdr_section(xdr_alerts):
    """Print XDR correlation alerts section."""
    print(f"\n{C.BOLD}{'─' * 72}{C.RESET}")
    print(f"{C.BOLD}  XDR — CROSS-SOURCE CORRELATION ALERTS{C.RESET}")
    print(f"{C.BOLD}{'─' * 72}{C.RESET}")

    if not xdr_alerts:
        print(f"{C.GREEN}  [✓] No multi-stage attack chains detected.{C.RESET}")
        return

    for sev in ["CRITICAL", "HIGH", "MEDIUM"]:
        count = len([a for a in xdr_alerts if a["Severity"] == sev])
        if count:
            col = SEV_COLOR.get(sev, C.WHITE)
            print(f"  {col}{sev:<8}{C.RESET} : {count} correlation(s)")

    print()
    for a in xdr_alerts:
        col = SEV_COLOR.get(a["Severity"], C.WHITE)
        print(
            f"  {col}[{a['Severity']}]{C.RESET} {C.BOLD}{a['XDR_Alert']}{C.RESET}"
            f"\n  {'Source IP':<14}: {a['Source_IP']}"
            f"\n  {'Attack chain':<14}: {a['Stages']}"
            f"\n  {'Users':<14}: {a['Users']}"
            f"\n  {'Hosts':<14}: {a['Hosts']}"
            f"\n  {'Description':<14}: {a['Description']}"
            f"\n  {'MITRE Chain':<14}: {a['MITRE_Chain']}"
            f"\n  {'Stages hit':<14}: {a['Stage_Count']}"
        )
        print(f"  {C.MAGENTA}{'─' * 55}{C.RESET}")


def print_summary(events, edr_alerts, xdr_alerts):
    """Print top-level summary."""
    print(f"\n{C.BOLD}{'─' * 72}{C.RESET}")
    print(f"{C.BOLD}  XDR PLATFORM — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{C.RESET}")
    print(f"{C.BOLD}{'─' * 72}{C.RESET}")
    print(f"  Events processed     : {len(events)}")
    print(f"  EDR alerts           : {len(edr_alerts)}")
    print(f"  XDR correlations     : {len(xdr_alerts)}")

    critical = len([a for a in xdr_alerts if a["Severity"] == "CRITICAL"])
    if critical:
        print(f"  {C.MAGENTA}CRITICAL chains      : {critical}{C.RESET}")


def save_reports(edr_alerts, xdr_alerts, output_dir="reports"):
    """Export EDR and XDR alerts to CSV and JSON."""
    if not edr_alerts and not xdr_alerts:
        return

    os.makedirs(output_dir, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    if edr_alerts:
        edr_path = os.path.join(output_dir, f"edr_{ts}.csv")
        pd.DataFrame(edr_alerts).to_csv(edr_path, index=False)
        print(f"\n{C.GREEN}  [+] EDR report saved → {edr_path}{C.RESET}")

    if xdr_alerts:
        xdr_path = os.path.join(output_dir, f"xdr_{ts}.csv")
        pd.DataFrame(xdr_alerts).to_csv(xdr_path, index=False)
        print(f"{C.GREEN}  [+] XDR report saved → {xdr_path}{C.RESET}")

        json_path = os.path.join(output_dir, f"xdr_{ts}.json")
        with open(json_path, "w") as f:
            json.dump(xdr_alerts, f, indent=2)
        print(f"{C.GREEN}  [+] XDR JSON saved  → {json_path}{C.RESET}")


def parse_args():
    parser = argparse.ArgumentParser(
        description="XDR Platform — by Marhfour Mehdi"
    )
    parser.add_argument("--demo",   action="store_true", help="Run full attack simulation")
    parser.add_argument("-o", "--output", default="reports", help="Output directory")
    return parser.parse_args()


def main():
    print_banner()
    args = parse_args()

    print(f"  {C.CYAN}[*] Running full attack simulation...{C.RESET}")
    events = run_full_scenario()

    print(f"  {C.CYAN}[*] EDR agent monitoring {len(events)} events...{C.RESET}")
    edr_alerts = monitor(events)

    print(f"  {C.CYAN}[*] XDR correlator analyzing {len(edr_alerts)} EDR alerts...{C.RESET}\n")
    xdr_alerts = correlate(edr_alerts)

    print_summary(events, edr_alerts, xdr_alerts)
    print_edr_section(edr_alerts)
    print_xdr_section(xdr_alerts)
    save_reports(edr_alerts, xdr_alerts, args.output)

    print(f"\n{C.GREEN}  [✓] XDR analysis complete!{C.RESET}\n")


if __name__ == "__main__":
    main()