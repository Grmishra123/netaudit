"""
NetAudit - Subdomain Enumerator
DNS-based subdomain discovery using a wordlist.
"""

import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "admin", "api", "dev", "test", "staging",
    "blog", "shop", "cdn", "static", "media", "img", "images",
    "portal", "vpn", "remote", "secure", "login", "auth", "app",
    "mobile", "m", "beta", "old", "new", "demo", "docs", "help",
    "support", "status", "monitor", "dashboard", "panel", "manage",
    "db", "database", "sql", "mysql", "postgres", "mongo", "redis",
    "git", "gitlab", "github", "jenkins", "ci", "build", "deploy",
    "smtp", "pop", "imap", "ns1", "ns2", "mx", "mx1", "mx2",
    "intranet", "internal", "corp", "office", "vpn", "proxy",
    "download", "upload", "files", "store", "backup", "archive",
    "cloud", "aws", "azure", "gcp", "server", "host", "web",
]


@dataclass
class SubdomainResult:
    subdomain: str
    ip: str
    status: str = "found"


def check_subdomain(domain: str, sub: str) -> SubdomainResult | None:
    """Check if a subdomain resolves."""
    full = f"{sub}.{domain}"
    try:
        ip = socket.gethostbyname(full)
        return SubdomainResult(subdomain=full, ip=ip)
    except socket.gaierror:
        return None


def enumerate_subdomains(domain: str, threads: int = 50,
                          wordlist: list[str] | None = None,
                          callback=None) -> list[SubdomainResult]:
    """Enumerate subdomains using DNS resolution."""
    words = wordlist or SUBDOMAIN_WORDLIST
    results = []

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(check_subdomain, domain, sub): sub
            for sub in words
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)
                if callback:
                    callback(result)

    results.sort(key=lambda x: x.subdomain)
    return results
