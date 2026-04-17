import re
import sys
from typing import Any, Dict

from colorama import Fore, Style, init
from tqdm import tqdm

from config import OUTPUT_DIR, WORDLIST_PATH, setup_logging
from modules import (
    CredentialCheck,
    EmailHarvester,
    GitHubRecon,
    PortScanner,
    SubdomainEnum,
    ThreatScore,
    WhoisDNS,
)
from report.report_generator import ReportGenerator

init(autoreset=True)
setup_logging()


def print_banner() -> None:
    banner = r"""
   ____   _____ _____ _   _ _______      _____  ______ _____ ____  _   _
  / __ \ / ____|_   _| \ | |__   __|    |  __ \|  ____/ ____/ __ \| \ | |
 | |  | | (___   | | |  \| |  | | ______| |__) | |__ | |   | |  | |  \| |
 | |  | |\___ \  | | | . ` |  | ||______|  _  /|  __|| |   | |  | | . ` |
 | |__| |____) |_| |_| |\  |  | |       | | \ \| |___| |___| |__| | |\  |
  \____/|_____/|_____|_| \_|  |_|       |_|  \_\______\_____\____/|_| \_|
"""
    print(Fore.CYAN + banner + Style.RESET_ALL)


def run_scan(domain: str) -> Dict[str, Any]:
    print_banner()
    print(Fore.GREEN + f"[+] Starting scan for {domain}" + Style.RESET_ALL)

    results: Dict[str, Any] = {}
    steps = [
        "Step 1/7: WHOIS & DNS",
        "Step 2/7: Subdomain Enumeration",
        "Step 3/7: Email Harvesting",
        "Step 4/7: Credential Check",
        "Step 5/7: Port Scanning",
        "Step 6/7: GitHub Recon",
        "Step 7/7: Threat Scoring",
    ]

    with tqdm(total=7, desc="OSINT Scan Progress", unit="module") as progress:
        try:
            print(Fore.CYAN + steps[0] + Style.RESET_ALL)
            results["whois_dns"] = WhoisDNS().run(domain)
        except Exception as exc:
            print(Fore.RED + f"[ERROR] WHOIS/DNS failed: {exc}" + Style.RESET_ALL)
            results["whois_dns"] = {}
        progress.update(1)

        try:
            print(Fore.CYAN + steps[1] + Style.RESET_ALL)
            results["subdomain_enum"] = SubdomainEnum().run(domain, WORDLIST_PATH)
        except Exception as exc:
            print(Fore.RED + f"[ERROR] Subdomain enum failed: {exc}" + Style.RESET_ALL)
            results["subdomain_enum"] = {}
        progress.update(1)

        try:
            print(Fore.CYAN + steps[2] + Style.RESET_ALL)
            results["email_harvester"] = EmailHarvester().run(domain)
        except Exception as exc:
            print(Fore.RED + f"[ERROR] Email harvester failed: {exc}" + Style.RESET_ALL)
            results["email_harvester"] = {"emails": [], "total_count": 0}
        progress.update(1)

        try:
            print(Fore.CYAN + steps[3] + Style.RESET_ALL)
            emails = results.get("email_harvester", {}).get("emails", [])
            page_hits = results.get("email_harvester", {}).get("email_occurrences", {})
            results["credential_check"] = CredentialCheck().run(emails, page_hits)
        except Exception as exc:
            print(Fore.RED + f"[ERROR] Credential check failed: {exc}" + Style.RESET_ALL)
            results["credential_check"] = {}
        progress.update(1)

        try:
            print(Fore.CYAN + steps[4] + Style.RESET_ALL)
            results["port_scanner"] = PortScanner().run(domain)
        except Exception as exc:
            print(Fore.RED + f"[ERROR] Port scanner failed: {exc}" + Style.RESET_ALL)
            results["port_scanner"] = {}
        progress.update(1)

        try:
            print(Fore.CYAN + steps[5] + Style.RESET_ALL)
            results["github"] = GitHubRecon().run(domain)
        except Exception as exc:
            print(Fore.RED + f"[ERROR] GitHub recon failed: {exc}" + Style.RESET_ALL)
            results["github"] = {
                "exposed_secrets": [],
                "github_risk": {"risk_score": 0, "risk_label": "LOW"},
                "total_secrets_found": 0,
            }
        progress.update(1)

        try:
            print(Fore.CYAN + steps[6] + Style.RESET_ALL)
            threat_data = ThreatScore().run(results)
            results["threat_score"] = threat_data
        except Exception as exc:
            print(Fore.RED + f"[ERROR] Threat scoring failed: {exc}" + Style.RESET_ALL)
            threat_data = {"score": 0, "label": "LOW", "color": "green", "recommendations": []}
            results["threat_score"] = threat_data
        progress.update(1)

    report_paths = ReportGenerator(output_dir=OUTPUT_DIR).run(domain, results, threat_data)
    results["report"] = report_paths

    sub_count = len(results.get("subdomain_enum", {}).get("all_subdomains", []))
    email_count = results.get("email_harvester", {}).get("total_count", 0)
    breached_count = sum(
        1 for _, data in results.get("credential_check", {}).items() if data.get("severity") in {"HIGH", "CRITICAL"}
    )
    open_ports = len(results.get("port_scanner", {}).get("open_ports", []))
    github_secrets = results.get("github", {}).get("total_secrets_found", 0)

    print("\n" + Fore.GREEN + "===== SCAN SUMMARY =====" + Style.RESET_ALL)
    print(f"Threat Score: {threat_data.get('score', 0)} ({threat_data.get('label', 'LOW')})")
    print(f"Subdomains Found: {sub_count}")
    print(f"Emails Found: {email_count}")
    print(f"Breached Emails: {breached_count}")
    print(f"Open Ports: {open_ports}")
    print(f"GitHub Secrets Found: {github_secrets}")
    print(f"Report saved at: {report_paths.get('pdf_path', '')}")

    return results


def _is_valid_domain(domain: str) -> bool:
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,}$"
    return bool(re.match(pattern, domain))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(Fore.YELLOW + "Usage: python main.py <domain>" + Style.RESET_ALL)
        sys.exit(1)

    target_domain = sys.argv[1].strip().lower()
    if not _is_valid_domain(target_domain):
        print(Fore.RED + "Invalid domain format. Example: example.com" + Style.RESET_ALL)
        sys.exit(1)

    run_scan(target_domain)
