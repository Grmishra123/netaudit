"""
NetAudit - Test Suite
"""

import pytest
import socket
from unittest.mock import patch, MagicMock
from netaudit.scanner import (
    scan_tcp_port, resolve_target, guess_os,
    NetAuditScanner, COMMON_PORTS, SERVICE_MAP
)
from netaudit.subdomains import check_subdomain


class TestPortScanner:
    def test_scan_open_port(self):
        """Test scanning a known open port on localhost."""
        import socketserver, threading
        class Handler(socketserver.BaseRequestHandler):
            def handle(self): self.request.recv(1024)
        server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever)
        t.daemon = True; t.start()
        result = scan_tcp_port("127.0.0.1", port, timeout=2.0, grab=False)
        server.shutdown()
        assert result.state == "open"
        assert result.port == port

    def test_scan_closed_port(self):
        result = scan_tcp_port("127.0.0.1", 19999, timeout=0.5, grab=False)
        assert result.state in ("closed", "filtered")

    def test_service_map(self):
        result = scan_tcp_port("127.0.0.1", 80, timeout=0.1, grab=False)
        assert result.service == "HTTP"

    def test_unknown_service(self):
        result = scan_tcp_port("127.0.0.1", 19998, timeout=0.1, grab=False)
        assert result.service == "unknown"


class TestResolver:
    def test_resolve_localhost(self):
        ip, hostname = resolve_target("localhost")
        assert ip == "127.0.0.1"

    def test_resolve_invalid(self):
        with pytest.raises(ValueError):
            resolve_target("thisisaninvalidhostname_____99999.invalid")

    def test_resolve_ip(self):
        ip, _ = resolve_target("127.0.0.1")
        assert ip == "127.0.0.1"


class TestOsGuess:
    def test_windows_fingerprint(self):
        assert "Windows" in guess_os([135, 445, 3389])

    def test_linux_fingerprint(self):
        assert "Linux" in guess_os([22, 111, 80])

    def test_unknown(self):
        assert guess_os([12345]) == "Unknown"

    def test_empty(self):
        assert guess_os([]) == "Unknown"


class TestSubdomains:
    def test_check_valid_subdomain(self):
        result = check_subdomain("google.com", "www")
        assert result is not None
        assert result.subdomain == "www.google.com"
        assert result.ip != ""

    def test_check_invalid_subdomain(self):
        result = check_subdomain("google.com", "thisdoesnotexist999xyz")
        assert result is None


class TestScannerProfiles:
    def test_quick_profile_ports(self):
        scanner = NetAuditScanner("127.0.0.1", profile="quick")
        ports = scanner._get_ports()
        assert ports == COMMON_PORTS

    def test_full_profile_ports(self):
        scanner = NetAuditScanner("127.0.0.1", profile="full")
        ports = scanner._get_ports()
        assert len(ports) == 1024
        assert 1 in ports and 1024 in ports

    def test_custom_port_range(self):
        scanner = NetAuditScanner("127.0.0.1", port_range=(80, 90))
        ports = scanner._get_ports()
        assert ports == list(range(80, 91))

    def test_scanner_stop(self):
        scanner = NetAuditScanner("127.0.0.1")
        scanner.stop()
        assert scanner._stop is True


class TestServiceMap:
    def test_common_services_present(self):
        assert SERVICE_MAP[22] == "SSH"
        assert SERVICE_MAP[80] == "HTTP"
        assert SERVICE_MAP[443] == "HTTPS"
        assert SERVICE_MAP[3306] == "MySQL"
        assert SERVICE_MAP[3389] == "RDP"
