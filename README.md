# OSINT Recon Tool

Automated API-free OSINT reconnaissance tool for authorized security testing.

## Features
- WHOIS and DNS intelligence with SPF/DMARC/MX risk analysis
- Multi-technique subdomain enumeration (crt.sh + bruteforce + permutations)
- Deep web crawling for email harvesting and employee-name heuristics
- Local credential exposure simulation with entropy and predictability modeling
- Multithreaded local socket port scanning with banner grabbing
- Weighted threat intelligence scoring engine (0-100)
- HTML and PDF reporting
- Flask web UI with real-time progress events
- Structured logging to output/logs/osint.log

## No API Dependencies
This project does not use external security APIs or API keys. It relies only on open-source intelligence techniques and local analysis models.

## Usage

### CLI
```bash
c:/Users/ASUS/CNS_MP/.venv/Scripts/python.exe main.py example.com
```

### Web UI
```bash
c:/Users/ASUS/CNS_MP/.venv/Scripts/python.exe ui/app.py
```
Then open http://127.0.0.1:5000

## Important
Use only on domains you own or have explicit permission to test.
