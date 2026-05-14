#!/usr/bin/env python3
"""
NetAudit - CLI Interface
Network security auditing tool with rich terminal output.
"""

import argparse
import sys
import time
import threading
from netaudit.scanner import NetAuditScanner, resolve_target
from netaudit.subdomains import enumerate_subdomains
from netaudit.reporter import generate_html, generate_json

# ANSI colors
G = "\033[92m"   # green
DG = "\033[32m"  # dim green
R = "\033[91m"   # red
Y = "\033[93m"   # yellow
C = "\033[96m"   # cyan
W = "\033[97m"   # white
D = "\033[90m"   # dark gray
B = "\033[1m"    # bold
X = "\033[0m"    # reset

BANNER = f"""{G}
  ███╗   ██╗███████╗████████╗ █████╗ ██╗   ██╗██████╗ ██╗████████╗
  ████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝
  ██╔██╗ ██║█████╗     ██║   ███████║██║   ██║██║  ██║██║   ██║
  ██║╚██╗██║██╔══╝     ██║   ██╔══██║██║   ██║██║  ██║██║   ██║
  ██║ ╚████║███████╗   ██║   ██║  ██║╚██████╔╝██████╔╝██║   ██║
  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝
{DG}  Network Security Auditor v1.0 — by Grishab Mishra
  github.com/Grmishra123                          For authorized use only{X}
"""

SPINNER = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]


def spinner_thread(msg, stop_event):
    i = 0
    while not stop_event.is_set():
        print(f"\r{DG}{SPINNER[i % len(SPINNER)]}{X} {msg}...", end="", flush=True)
        time.sleep(0.08)
        i += 1
    print(f"\r{' ' * (len(msg) + 10)}\r", end="")


def print_header(target, ip, hostname, profile):
    print(f"\n{DG}{'─' * 60}{X}")
    print(f"  {W}Target   {X}: {G}{target}{X}")
    print(f"  {W}IP       {X}: {G}{ip}{X}")
    print(f"  {W}Hostname {X}: {DG}{hostname}{X}")
    print(f"  {W}Profile  {X}: {C}{profile.upper()}{X}")
    print(f"{DG}{'─' * 60}{X}\n")


def print_port(port_result):
    risk = f" {R}⚠  {port_result.risk[:50]}{X}" if port_result.risk else f" {DG}✓{X}"
    banner = f" {D}» {port_result.banner[:60]}{X}" if port_result.banner else ""
    print(f"  {G}[OPEN]{X} {W}{port_result.port:<6}{X} {C}{port_result.service:<16}{X}{risk}{banner}")


def print_summary(result):
    risk_ports = [p for p in result.ports if p.risk]
    risk_level = "HIGH" if len(risk_ports) >= 3 else "MEDIUM" if risk_ports else "LOW"
    risk_color = R if risk_level == "HIGH" else Y if risk_level == "MEDIUM" else G

    print(f"\n{DG}{'─' * 60}{X}")
    print(f"  {W}Scan Complete{X}")
    print(f"  Open ports   : {G}{result.total_open}{X}")
    print(f"  Risky ports  : {R if risk_ports else G}{len(risk_ports)}{X}")
    print(f"  OS guess     : {C}{result.os_guess}{X}")
    print(f"  Duration     : {DG}{result.duration}s{X}")
    print(f"  Risk level   : {risk_color}{B}{risk_level}{X}")
    print(f"{DG}{'─' * 60}{X}\n")


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="NetAudit — Network Security Auditor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
{G}Examples:{X}
  python netaudit.py scanme.nmap.org
  python netaudit.py 192.168.1.1 --profile full
  python netaudit.py example.com --profile quick --subdomains
  python netaudit.py 10.0.0.1 --ports 1-1000 --report html
  python netaudit.py target.com --profile stealth --output ./reports
        """
    )

    parser.add_argument("target", help="Target hostname or IP address")
    parser.add_argument("--profile", choices=["quick", "full", "stealth", "all"],
                        default="quick", help="Scan profile (default: quick)")
    parser.add_argument("--ports", metavar="START-END",
                        help="Custom port range e.g. 1-1000")
    parser.add_argument("--threads", type=int, default=100,
                        help="Number of threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("--subdomains", action="store_true",
                        help="Run subdomain enumeration")
    parser.add_argument("--report", choices=["html", "json", "both"],
                        help="Generate report file(s)")
    parser.add_argument("--output", default=".",
                        help="Output directory for reports (default: .)")
    parser.add_argument("--no-banner", action="store_true",
                        help="Skip banner grabbing (faster)")

    args = parser.parse_args()

    # Parse port range
    port_range = None
    if args.ports:
        try:
            start, end = map(int, args.ports.split("-"))
            port_range = (start, end)
        except ValueError:
            print(f"{R}[!] Invalid port range format. Use START-END (e.g. 1-1000){X}")
            sys.exit(1)

    # Resolve target
    try:
        stop = threading.Event()
        t = threading.Thread(target=spinner_thread, args=(f"Resolving {args.target}", stop))
        t.start()
        ip, hostname = resolve_target(args.target)
        stop.set(); t.join()
        print(f"  {G}[✓]{X} Resolved {W}{args.target}{X} → {G}{ip}{X}")
    except ValueError as e:
        stop.set(); t.join()
        print(f"\n{R}[!] {e}{X}")
        sys.exit(1)

    print_header(args.target, ip, hostname, args.profile)

    # Port scan
    found_ports = []
    def on_port(p):
        found_ports.append(p)
        print_port(p)

    print(f"{DG}[*] Starting port scan...{X}\n")

    scanner = NetAuditScanner(
        target=args.target,
        profile=args.profile,
        threads=args.threads,
        timeout=args.timeout,
        port_range=port_range,
        callback=on_port,
    )

    result = scanner.scan()
    print_summary(result)

    # Subdomain enumeration
    subdomains = None
    if args.subdomains:
        print(f"{DG}[*] Enumerating subdomains for {args.target}...{X}\n")
        found_subs = []
        def on_sub(s):
            found_subs.append(s)
            print(f"  {G}[FOUND]{X} {W}{s.subdomain}{X} → {DG}{s.ip}{X}")

        subdomains = enumerate_subdomains(args.target, callback=on_sub)
        print(f"\n  {G}[✓]{X} Found {len(subdomains)} subdomains\n")

    # Reports
    if args.report:
        import os
        os.makedirs(args.output, exist_ok=True)
        if args.report in ("html", "both"):
            path = generate_html(result, subdomains, args.output)
            print(f"  {G}[✓]{X} HTML report saved → {W}{path}{X}")
        if args.report in ("json", "both"):
            path = generate_json(result, args.output)
            print(f"  {G}[✓]{X} JSON report saved → {W}{path}{X}")
        print()

    print(f"{DG}  NetAudit complete. Stay ethical. 🔐{X}\n")


if __name__ == "__main__":
    main()
