from datetime import datetime
from typing import Any, Dict, List

import dns.resolver
import whois
from colorama import Fore, Style
from ipwhois import IPWhois

from config import get_logger


class WhoisDNS:
    def __init__(self) -> None:
        self.logger = get_logger("WhoisDNS")

    def _log(self, message: str, color: str = Fore.CYAN) -> None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"{color}[{timestamp}] [WhoisDNS] {message}{Style.RESET_ALL}")
        self.logger.info(message)

    def _normalize_date(self, value: Any) -> str:
        if isinstance(value, list) and value:
            value = value[0]
        return str(value) if value else ""

    def get_whois(self, domain: str) -> Dict[str, Any]:
        try:
            self._log(f"Fetching WHOIS for {domain}...")
            data = whois.whois(domain)
            return {
                "registrar": data.registrar,
                "creation_date": self._normalize_date(data.creation_date),
                "expiration_date": self._normalize_date(data.expiration_date),
                "name_servers": list(data.name_servers) if data.name_servers else [],
                "org": getattr(data, "org", "") or getattr(data, "organization", ""),
                "country": getattr(data, "country", ""),
                "emails": data.emails if isinstance(data.emails, list) else ([data.emails] if data.emails else []),
            }
        except Exception as exc:
            self._log(f"WHOIS failed: {exc}", Fore.YELLOW)
            return {}

    def get_dns_records(self, domain: str) -> Dict[str, List[str]]:
        record_types = ["A", "MX", "TXT", "NS", "CNAME", "SOA"]
        results: Dict[str, List[str]] = {}
        try:
            self._log(f"Resolving DNS records for {domain}...")
            for rtype in record_types:
                try:
                    answers = dns.resolver.resolve(domain, rtype)
                    results[rtype] = [str(answer).strip('"') for answer in answers]
                except Exception:
                    results[rtype] = []
            return results
        except Exception as exc:
            self._log(f"DNS record fetch failed: {exc}", Fore.YELLOW)
            return {}

    def get_reverse_ip(self, ip: str) -> Dict[str, Any]:
        try:
            self._log(f"Running reverse IP WHOIS for {ip}...")
            obj = IPWhois(ip)
            data = obj.lookup_rdap(depth=1)
            return {
                "asn": data.get("asn", ""),
                "asn_description": data.get("asn_description", ""),
                "network": data.get("network", {}).get("cidr", ""),
                "country": data.get("network", {}).get("country", ""),
            }
        except Exception as exc:
            self._log(f"Reverse IP lookup failed: {exc}", Fore.YELLOW)
            return {}

    def check_spf_dmarc(self, domain: str) -> Dict[str, Any]:
        spf_record = ""
        dmarc_record = ""
        spf_exists = False
        dmarc_exists = False

        try:
            self._log("Checking SPF and DMARC records...")
            try:
                txt_records = dns.resolver.resolve(domain, "TXT")
                for record in txt_records:
                    value = str(record).strip('"')
                    if value.lower().startswith("v=spf1"):
                        spf_exists = True
                        spf_record = value
                        break
            except Exception:
                pass

            try:
                dmarc_records = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
                for record in dmarc_records:
                    value = str(record).strip('"')
                    if value.lower().startswith("v=dmarc1"):
                        dmarc_exists = True
                        dmarc_record = value
                        break
            except Exception:
                pass

            return {
                "spf_exists": spf_exists,
                "dmarc_exists": dmarc_exists,
                "spf_record": spf_record,
                "dmarc_record": dmarc_record,
            }
        except Exception as exc:
            self._log(f"SPF/DMARC check failed: {exc}", Fore.YELLOW)
            return {
                "spf_exists": False,
                "dmarc_exists": False,
                "spf_record": "",
                "dmarc_record": "",
            }

    def _analyze_spf(self, spf_record: str) -> Dict[str, Any]:
        if not spf_record:
            return {"valid": False, "over_permissive": True, "issues": ["Missing SPF record"], "risk": 40}

        issues: List[str] = []
        lower_record = spf_record.lower()
        over_permissive = "+all" in lower_record or "all" in lower_record and "-all" not in lower_record

        if over_permissive:
            issues.append("Overly permissive SPF policy detected")
        if "~all" in lower_record:
            issues.append("SPF uses soft fail (~all); consider hard fail (-all)")

        risk = 30 if over_permissive else (10 if issues else 0)
        return {
            "valid": spf_record.startswith("v=spf1"),
            "over_permissive": over_permissive,
            "issues": issues,
            "risk": risk,
        }

    def _analyze_dmarc(self, dmarc_record: str) -> Dict[str, Any]:
        if not dmarc_record:
            return {
                "exists": False,
                "policy": "missing",
                "issues": ["DMARC record missing"],
                "risk": 40,
            }

        lower = dmarc_record.lower()
        policy = "unknown"
        for candidate in ["none", "quarantine", "reject"]:
            if f"p={candidate}" in lower:
                policy = candidate
                break

        issues = []
        if policy == "none":
            issues.append("DMARC policy is p=none; monitoring only")
        if "rua=" not in lower:
            issues.append("DMARC aggregate reporting (rua) not configured")

        risk = 20 if policy == "none" else (10 if policy == "quarantine" else 0)
        if policy == "missing":
            risk = 40

        return {
            "exists": True,
            "policy": policy,
            "issues": issues,
            "risk": risk,
        }

    def _analyze_mx(self, dns_data: Dict[str, List[str]]) -> Dict[str, Any]:
        mx_records = dns_data.get("MX", [])
        issues: List[str] = []
        risk = 0

        if not mx_records:
            issues.append("No MX records found")
            risk += 25
        else:
            if len(mx_records) == 1:
                issues.append("Single MX record increases availability risk")
                risk += 8
            if any("localhost" in mx.lower() for mx in mx_records):
                issues.append("Potentially invalid MX target (localhost)")
                risk += 20

        return {"mx_count": len(mx_records), "issues": issues, "risk": risk}

    def dns_risk_score(self, dns_data: Dict[str, List[str]], spf_dmarc: Dict[str, Any]) -> Dict[str, Any]:
        spf_analysis = self._analyze_spf(spf_dmarc.get("spf_record", ""))
        dmarc_analysis = self._analyze_dmarc(spf_dmarc.get("dmarc_record", ""))
        mx_analysis = self._analyze_mx(dns_data)

        raw_score = spf_analysis["risk"] + dmarc_analysis["risk"] + mx_analysis["risk"]
        score = min(100, raw_score)
        findings = spf_analysis["issues"] + dmarc_analysis["issues"] + mx_analysis["issues"]

        return {
            "score": score,
            "spf": spf_analysis,
            "dmarc": dmarc_analysis,
            "mx": mx_analysis,
            "findings": findings,
        }

    def run(self, domain: str) -> Dict[str, Any]:
        try:
            self._log(f"Starting WHOIS/DNS module for {domain}", Fore.GREEN)
            whois_data = self.get_whois(domain)
            dns_data = self.get_dns_records(domain)
            spf_dmarc = self.check_spf_dmarc(domain)

            ip = ""
            if dns_data.get("A"):
                ip = dns_data["A"][0]

            reverse_ip = self.get_reverse_ip(ip) if ip else {}
            dns_security = self.dns_risk_score(dns_data, spf_dmarc)

            return {
                "whois": whois_data,
                "dns": dns_data,
                "reverse_ip": reverse_ip,
                "spf_dmarc": spf_dmarc,
                "dns_security": dns_security,
            }
        except Exception as exc:
            self._log(f"Module failed: {exc}", Fore.RED)
            return {}
