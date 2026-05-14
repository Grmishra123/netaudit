"""
NetAudit - Core Scanner Engine
Threaded TCP/UDP port scanner with banner grabbing and service detection.
"""

import socket
import threading
import time
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1723, 3306, 3389, 5900, 8080, 8443, 8888, 9200, 27017
]

SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Alt",
    9200: "Elasticsearch", 27017: "MongoDB"
}

RISKY_PORTS = {
    21: "FTP transmits credentials in plaintext",
    23: "Telnet transmits all data in plaintext",
    445: "SMB — common ransomware vector",
    3389: "RDP — common brute-force target",
    5900: "VNC — often misconfigured",
    27017: "MongoDB — often exposed without auth",
    9200: "Elasticsearch — often exposed without auth",
}


@dataclass
class PortResult:
    port: int
    state: str  # open, closed, filtered
    service: str = ""
    banner: str = ""
    risk: str = ""
    scan_time: float = 0.0


@dataclass
class ScanResult:
    target: str
    ip: str
    hostname: str
    scan_start: str
    scan_end: str = ""
    duration: float = 0.0
    ports: list = field(default_factory=list)
    os_guess: str = "Unknown"
    total_open: int = 0
    scan_profile: str = "quick"


def resolve_target(target: str) -> tuple[str, str]:
    """Resolve hostname to IP and get reverse DNS."""
    try:
        ip = socket.gethostbyname(target)
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except socket.herror:
            hostname = target
        return ip, hostname
    except socket.gaierror:
        raise ValueError(f"Cannot resolve target: {target}")


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    """Grab service banner from open port."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))

        # Send probes for common services
        if port in [80, 8080, 8443, 8888]:
            s.send(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
        elif port == 22:
            pass  # SSH sends banner automatically
        elif port == 21:
            pass  # FTP sends banner automatically
        else:
            s.send(b"\r\n")

        banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
        s.close()

        # Clean up banner
        banner = " | ".join(banner.split("\n")[:2])
        return banner[:120] if banner else ""
    except Exception:
        return ""


def scan_tcp_port(ip: str, port: int, timeout: float = 1.0, grab: bool = True) -> PortResult:
    """Scan a single TCP port."""
    start = time.time()
    result = PortResult(port=port, state="closed", service=SERVICE_MAP.get(port, "unknown"))

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        conn = s.connect_ex((ip, port))
        elapsed = time.time() - start

        if conn == 0:
            result.state = "open"
            result.scan_time = round(elapsed * 1000, 2)
            result.risk = RISKY_PORTS.get(port, "")
            if grab:
                result.banner = grab_banner(ip, port)
        else:
            result.state = "closed"
        s.close()
    except socket.timeout:
        result.state = "filtered"
    except Exception:
        result.state = "filtered"

    return result


def guess_os(open_ports: list[int]) -> str:
    """Rough OS fingerprinting based on open ports."""
    port_set = set(open_ports)
    if 3389 in port_set or 135 in port_set or 445 in port_set:
        return "Windows (likely)"
    if 22 in port_set and 111 in port_set:
        return "Linux/Unix (likely)"
    if 22 in port_set and 80 in port_set:
        return "Linux/Unix (likely)"
    if 548 in port_set or 631 in port_set:
        return "macOS (possible)"
    return "Unknown"


class NetAuditScanner:
    def __init__(self, target: str, profile: str = "quick",
                 threads: int = 100, timeout: float = 1.0,
                 port_range: Optional[tuple] = None,
                 callback=None):
        self.target = target
        self.profile = profile
        self.threads = threads
        self.timeout = timeout
        self.port_range = port_range
        self.callback = callback  # progress callback(port, result)
        self._stop = False

    def _get_ports(self) -> list[int]:
        if self.port_range:
            return list(range(self.port_range[0], self.port_range[1] + 1))
        profiles = {
            "quick": COMMON_PORTS,
            "full": list(range(1, 1025)),
            "stealth": COMMON_PORTS,
            "all": list(range(1, 65536)),
        }
        return profiles.get(self.profile, COMMON_PORTS)

    def scan(self) -> ScanResult:
        ip, hostname = resolve_target(self.target)
        ports = self._get_ports()
        grab_banners = self.profile != "stealth"

        result = ScanResult(
            target=self.target,
            ip=ip,
            hostname=hostname,
            scan_start=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            scan_profile=self.profile
        )

        start_time = time.time()
        open_ports = []

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {
                executor.submit(scan_tcp_port, ip, port, self.timeout, grab_banners): port
                for port in ports
            }
            for future in as_completed(futures):
                if self._stop:
                    break
                port_result = future.result()
                if port_result.state == "open":
                    result.ports.append(port_result)
                    open_ports.append(port_result.port)
                    if self.callback:
                        self.callback(port_result)

        result.ports.sort(key=lambda x: x.port)
        result.total_open = len(result.ports)
        result.os_guess = guess_os(open_ports)
        result.scan_end = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        result.duration = round(time.time() - start_time, 2)

        return result

    def stop(self):
        self._stop = True
