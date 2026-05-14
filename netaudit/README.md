# NetAudit

NetAudit is a Python-based network security auditing tool for port scanning, service detection, banner grabbing, subdomain enumeration, and security reporting.

This project was built to improve understanding of network security, secure scanning workflows, and automated vulnerability analysis.

For authorized testing only.

## Features

- Multi-threaded TCP port scanning
- Service detection for common ports
- Banner grabbing for version identification
- Basic OS fingerprinting
- DNS-based subdomain enumeration
- Risk assessment for exposed services
- HTML and JSON report generation
- Custom scan profiles
- Configurable port ranges
- Concurrent scanning with adjustable threads

## Installation

Clone the repository:

```bash
git clone https://github.com/Grmishra123/netaudit.git
cd netaudit
```

Python 3.10+ is recommended.

No external dependencies are required for core scanning functionality.

Check Python version:

```bash
python --version
```

## Usage

Quick scan:

```bash
python netaudit.py scanme.nmap.org
```

Full scan with HTML report:

```bash
python netaudit.py 192.168.1.1 --profile full --report html
```

Run subdomain enumeration:

```bash
python netaudit.py example.com --subdomains
```

Custom port range:

```bash
python netaudit.py 10.0.0.1 --ports 1-10000
```

Generate JSON report:

```bash
python netaudit.py target.com --report json
```

Run full audit with all features:

```bash
python netaudit.py example.com --profile full --subdomains --report both
```

## Scan Profiles

| Profile | Description |
|---|---|
| quick | Scans common ports |
| full | Scans ports 1-1024 |
| stealth | Disables banner grabbing |
| all | Scans ports 1-65535 |

## Sample Output

```text
[OPEN] 22    SSH      SSH-2.0-OpenSSH_8.9p1
[OPEN] 80    HTTP     nginx
[OPEN] 443   HTTPS
[OPEN] 3389  RDP      Potential brute-force target

Open ports  : 4
Risky ports : 1
OS guess    : Windows
Duration    : 3.24s
Risk level  : Medium
```

## Project Structure

```text
netaudit/
├── netaudit.py
├── netaudit/
│   ├── scanner.py
│   ├── subdomains.py
│   └── reporter.py
├── tests/
│   └── test_netaudit.py
└── requirements.txt
```

## Testing

Run tests with:

```bash
pytest tests/ -v
```

Current test coverage includes:

- Open and closed port detection
- Service identification
- Hostname and IP resolution
- OS fingerprinting logic
- Subdomain enumeration
- Scan profiles and custom ranges

## Command Line Options

```text
usage: netaudit.py [-h] [--profile {quick,full,stealth,all}]
                   [--ports START-END] [--threads N]
                   [--timeout SEC] [--subdomains]
                   [--report {html,json,both}]
                   [--output DIR] [--no-banner]
                   target
```

## Future Improvements

- Add role-based access control
- Improve reporting and analytics
- Add Docker support
- Expand OS fingerprinting logic
- Add scheduled scanning support

## License

MIT License

## Author

Grishab Mishra

GitHub:
https://github.com/Grmishra123
