# 🔍 NetAudit

A full-featured **network security auditing tool** built in Python — no external dependencies required for core scanning.

> ⚠️ **For authorized use only.** Only scan systems you own or have explicit permission to test.

---

## ✨ Features

| Feature | Details |
|---|---|
| ⚡ Threaded TCP Scanner | Up to 100 concurrent threads for fast scanning |
| 🏷️ Service Detection | Identifies 24+ common services by port |
| 📢 Banner Grabbing | Pulls service banners to identify software versions |
| 🖥️ OS Fingerprinting | Guesses target OS from open port patterns |
| 🌐 Subdomain Enumeration | DNS-based discovery across 60+ common subdomains |
| ⚠️ Risk Assessment | Flags dangerous open ports with explanations |
| 📊 HTML Reports | Beautiful dark-themed security audit reports |
| 🗂️ JSON Export | Machine-readable output for further processing |
| 🎯 Scan Profiles | Quick · Full · Stealth · All |
| 🔧 Custom Port Ranges | Specify any port range with `--ports START-END` |

---

## 🚀 Installation

```bash
# Clone the repository
git clone https://github.com/Grmishra123/netaudit.git
cd netaudit

# No external dependencies needed! Uses Python standard library only.
# Python 3.10+ recommended
python --version
```

---

## 🎯 Usage

```bash
# Quick scan (common ports)
python netaudit.py scanme.nmap.org

# Full scan (all 1024 ports) with HTML report
python netaudit.py 192.168.1.1 --profile full --report html

# Quick scan + subdomain enumeration
python netaudit.py example.com --subdomains

# Custom port range
python netaudit.py 10.0.0.1 --ports 1-10000

# Stealth scan (no banner grabbing) + JSON export
python netaudit.py target.com --profile stealth --report json --output ./reports

# Full audit: all features
python netaudit.py example.com --profile full --subdomains --report both --output ./reports
```

---

## 📡 Scan Profiles

| Profile | Ports Scanned | Banner Grab | Use Case |
|---|---|---|---|
| `quick` | 24 common ports | ✅ | Fast overview |
| `full` | 1–1024 | ✅ | Standard audit |
| `stealth` | 24 common ports | ❌ | Lower noise |
| `all` | 1–65535 | ✅ | Comprehensive |

---

## 📊 Sample Output

```
  [OPEN] 22     SSH             ✓  » SSH-2.0-OpenSSH_8.9p1
  [OPEN] 80     HTTP            ✓  » HTTP/1.1 200 OK | Server: nginx
  [OPEN] 443    HTTPS           ✓
  [OPEN] 3389   RDP            ⚠  RDP — common brute-force target

  ──────────────────────────────────────────────────────────
  Open ports   : 4
  Risky ports  : 1
  OS guess     : Windows (likely)
  Duration     : 3.24s
  Risk level   : MEDIUM
  ──────────────────────────────────────────────────────────
```

---

## 🗂️ Project Structure

```
netaudit/
├── netaudit.py          # CLI entry point
├── netaudit/
│   ├── scanner.py       # Core TCP scanner engine
│   ├── subdomains.py    # DNS subdomain enumerator
│   └── reporter.py      # HTML & JSON report generator
├── tests/
│   └── test_netaudit.py # Full test suite (pytest)
└── requirements.txt     # No external deps!
```

---

## 🧪 Testing

```bash
pytest tests/ -v
```

Test coverage includes:
- ✅ Open/closed/filtered port detection
- ✅ Service mapping and identification
- ✅ Target resolution (hostname + IP)
- ✅ OS fingerprinting logic
- ✅ Subdomain resolution
- ✅ Scan profiles and port ranges

---

## ⚙️ Options

```
usage: netaudit.py [-h] [--profile {quick,full,stealth,all}]
                   [--ports START-END] [--threads N] [--timeout SEC]
                   [--subdomains] [--report {html,json,both}]
                   [--output DIR] [--no-banner]
                   target

positional arguments:
  target                Target hostname or IP address

options:
  --profile             Scan profile: quick, full, stealth, all (default: quick)
  --ports START-END     Custom port range e.g. 1-1000
  --threads N           Number of concurrent threads (default: 100)
  --timeout SEC         Connection timeout in seconds (default: 1.0)
  --subdomains          Run subdomain enumeration
  --report              Generate report: html, json, or both
  --output DIR          Output directory for reports (default: .)
  --no-banner           Skip banner grabbing (faster scans)
```

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 👤 Author

**Grishab Mishra** — [GitHub](https://github.com/Grmishra123) · [LinkedIn](https://www.linkedin.com/in/grishab-mishra-741786349/)

> Built for educational purposes and authorized security testing only.
