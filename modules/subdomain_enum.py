from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import json
import os
from time import perf_counter, sleep
from typing import Any, Dict, List, Set

import dns.resolver
import requests
from colorama import Fore, Style

from config import PERMUTATION_PREFIXES, get_logger


class SubdomainEnum:
    DNS_TIMEOUT_SEC = 1.5
    DNS_LIFETIME_SEC = 2.0
    CACHE_DIR = os.path.join("output", "cache")
    TAKEOVER_PROVIDERS = [
        "amazonaws.com",
        "github.io",
        "herokuapp.com",
        "azurewebsites.net",
        "fastly.net",
        "shopify.com",
    ]

    TAKEOVER_FINGERPRINTS = [
        "There isn't a GitHub Pages site here",
        "NoSuchBucket",
        "No such app",
        "The specified bucket does not exist",
        "There is no app configured at that hostname",
    ]

    SUSPICIOUS_KEYWORDS = ["admin", "internal", "staging", "dev", "test", "vpn", "secure", "auth"]

    def __init__(self) -> None:
        self.logger = get_logger("SubdomainEnum")

    def _log(self, message: str, color: str = Fore.CYAN) -> None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"{color}[{timestamp}] [SubdomainEnum] {message}{Style.RESET_ALL}")
        self.logger.info(message)

    def _http_get(self, url: str, timeout: int = 10, attempts: int = 3) -> requests.Response:
        headers = {
            "User-Agent": "Mozilla/5.0 (compatible; OSINTReconTool/1.0)",
            "Accept": "application/json,text/plain,*/*",
        }
        last_exc: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                return requests.get(url, timeout=timeout, headers=headers)
            except requests.exceptions.Timeout as exc:
                last_exc = exc
                if attempt < attempts:
                    wait_sec = attempt * 2
                    self._log(
                        f"Request timeout on attempt {attempt}/{attempts}, retrying in {wait_sec}s...",
                        Fore.YELLOW,
                    )
                    sleep(wait_sec)
            except requests.exceptions.RequestException as exc:
                last_exc = exc
                break
        raise last_exc if last_exc else RuntimeError("Unknown HTTP error")

    def _cache_path(self, domain: str) -> str:
        safe_domain = domain.replace("/", "_").replace("\\", "_")
        os.makedirs(self.CACHE_DIR, exist_ok=True)
        return os.path.join(self.CACHE_DIR, f"subdomains_{safe_domain}.json")

    def _load_cached_subdomains(self, domain: str) -> List[str]:
        try:
            path = self._cache_path(domain)
            if not os.path.exists(path):
                return []
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            items = data.get("subdomains", [])
            if isinstance(items, list):
                return sorted({str(item).strip().lower() for item in items if str(item).strip()})
        except Exception:
            return []
        return []

    def _save_cached_subdomains(self, domain: str, subdomains: List[str]) -> None:
        try:
            path = self._cache_path(domain)
            payload = {
                "domain": domain,
                "updated_at": datetime.now().isoformat(timespec="seconds"),
                "subdomains": sorted(set(subdomains)),
            }
            with open(path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
        except Exception:
            # Cache write failures should never break scanning.
            return

    def _parse_ct_rows(self, rows: List[Dict[str, Any]], domain: str) -> List[str]:
        found: Set[str] = set()
        for row in rows:
            name_value = str(row.get("name_value", ""))
            for entry in name_value.split("\n"):
                sub = entry.strip().lower().replace("*.", "")
                if sub.endswith(domain):
                    found.add(sub)
        return sorted(found)

    def _certspotter_lookup(self, domain: str) -> List[str]:
        try:
            self._log("crt.sh unavailable, trying CertSpotter fallback...", Fore.YELLOW)
            url = "https://api.certspotter.com/v1/issuances"
            params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
            response = requests.get(url, params=params, timeout=15)
            if response.status_code != 200:
                return []
            data = response.json()
            found: Set[str] = set()
            for row in data:
                for name in row.get("dns_names", []):
                    sub = str(name).strip().lower().replace("*.", "")
                    if sub.endswith(domain):
                        found.add(sub)
            return sorted(found)
        except Exception:
            return []

    def crtsh_lookup(self, domain: str) -> List[str]:
        urls = [
            f"https://crt.sh/?q=%.{domain}&output=json",
            f"https://crt.sh/?q={domain}&output=json",
        ]
        try:
            self._log("Querying crt.sh...")
            found: Set[str] = set()
            for url in urls:
                response = self._http_get(url, timeout=15, attempts=3)
                if response.status_code != 200:
                    continue
                try:
                    rows = response.json()
                except Exception:
                    rows = []
                for sub in self._parse_ct_rows(rows if isinstance(rows, list) else [], domain):
                    found.add(sub)

            if found:
                result = sorted(found)
                self._save_cached_subdomains(domain, result)
                return result

            fallback = self._certspotter_lookup(domain)
            if fallback:
                self._save_cached_subdomains(domain, fallback)
                return fallback

            cached = self._load_cached_subdomains(domain)
            if cached:
                self._log(f"Using cached certificate subdomains ({len(cached)}) due source timeout.", Fore.YELLOW)
                return cached
            return []
        except Exception as exc:
            self._log(f"crt.sh lookup failed: {exc}", Fore.YELLOW)
            fallback = self._certspotter_lookup(domain)
            if fallback:
                self._save_cached_subdomains(domain, fallback)
                return fallback
            cached = self._load_cached_subdomains(domain)
            if cached:
                self._log(f"Using cached certificate subdomains ({len(cached)}) due lookup failure.", Fore.YELLOW)
                return cached
            return []

    def brute_force(self, domain: str, wordlist_path: str) -> List[str]:
        try:
            self._log(f"Brute force enumeration using {wordlist_path}...")
            with open(wordlist_path, "r", encoding="utf-8") as f:
                words = [line.strip() for line in f if line.strip()]
        except Exception as exc:
            self._log(f"Wordlist read failed: {exc}", Fore.YELLOW)
            return []

        def resolve_subdomain(word: str) -> str:
            subdomain = f"{word}.{domain}".lower()
            try:
                resolver = dns.resolver.Resolver()
                resolver.timeout = self.DNS_TIMEOUT_SEC
                resolver.lifetime = self.DNS_LIFETIME_SEC
                resolver.resolve(subdomain, "A")
                return subdomain
            except Exception:
                return ""

        found: Set[str] = set()
        try:
            with ThreadPoolExecutor(max_workers=50) as executor:
                futures = [executor.submit(resolve_subdomain, w) for w in words]
                for future in as_completed(futures):
                    result = future.result()
                    if result:
                        found.add(result)
            return sorted(found)
        except Exception as exc:
            self._log(f"Brute force failed: {exc}", Fore.YELLOW)
            return []

    def generate_permutations(self, domain: str, base_subdomains: List[str]) -> List[str]:
        base_labels = [sub.split(".")[0] for sub in base_subdomains if sub.endswith(domain)]
        candidates: Set[str] = set()
        for prefix in PERMUTATION_PREFIXES:
            candidates.add(f"{prefix}.{domain}")
            for label in base_labels:
                candidates.add(f"{prefix}-{label}.{domain}")
                candidates.add(f"{label}-{prefix}.{domain}")
        return sorted(candidates)

    def resolve_subdomains(self, subdomains: List[str]) -> Dict[str, List[str]]:
        def resolve_one(subdomain: str) -> tuple[str, List[str]]:
            try:
                resolver = dns.resolver.Resolver()
                resolver.timeout = self.DNS_TIMEOUT_SEC
                resolver.lifetime = self.DNS_LIFETIME_SEC
                answers = resolver.resolve(subdomain, "A")
                return subdomain, [str(answer) for answer in answers]
            except Exception:
                return "", []

        resolved: Dict[str, List[str]] = {}
        try:
            with ThreadPoolExecutor(max_workers=50) as executor:
                futures = [executor.submit(resolve_one, subdomain) for subdomain in subdomains]
                for future in as_completed(futures):
                    subdomain, ips = future.result()
                    if subdomain and ips:
                        resolved[subdomain] = ips
        except Exception as exc:
            self._log(f"Permutation resolution failed: {exc}", Fore.YELLOW)
        return resolved

    def check_alive(self, subdomains: List[str]) -> List[Dict[str, Any]]:
        def probe(subdomain: str) -> Dict[str, Any]:
            urls = [f"https://{subdomain}", f"http://{subdomain}"]
            for url in urls:
                try:
                    start = perf_counter()
                    resp = requests.get(url, timeout=5, allow_redirects=True)
                    elapsed_ms = round((perf_counter() - start) * 1000, 2)
                    return {
                        "subdomain": subdomain,
                        "status_code": resp.status_code,
                        "redirect_url": resp.url,
                        "response_time_ms": elapsed_ms,
                        "alive": True,
                    }
                except Exception:
                    continue
            return {
                "subdomain": subdomain,
                "status_code": None,
                "redirect_url": "",
                "response_time_ms": None,
                "alive": False,
            }

        results: List[Dict[str, Any]] = []
        try:
            self._log("Checking subdomain liveness...")
            with ThreadPoolExecutor(max_workers=30) as executor:
                futures = [executor.submit(probe, sub) for sub in subdomains]
                for future in as_completed(futures):
                    results.append(future.result())
            return sorted(results, key=lambda x: x["subdomain"])
        except Exception as exc:
            self._log(f"Liveness check failed: {exc}", Fore.YELLOW)
            return []

    def check_takeover(self, subdomains: List[str]) -> List[Dict[str, str]]:
        findings: List[Dict[str, str]] = []

        for subdomain in subdomains:
            try:
                cname_records = dns.resolver.resolve(subdomain, "CNAME")
                cname = str(cname_records[0]).rstrip(".").lower()
            except Exception:
                continue

            provider_match = next((p for p in self.TAKEOVER_PROVIDERS if p in cname), "")
            if not provider_match:
                continue

            body = ""
            for url in (f"https://{subdomain}", f"http://{subdomain}"):
                try:
                    resp = requests.get(url, timeout=10)
                    body = resp.text[:5000]
                    break
                except Exception:
                    continue

            fingerprint = next((f for f in self.TAKEOVER_FINGERPRINTS if f.lower() in body.lower()), "")
            if fingerprint:
                findings.append(
                    {
                        "subdomain": subdomain,
                        "cname": cname,
                        "provider": provider_match,
                        "fingerprint": fingerprint,
                    }
                )

        return findings

    def detect_suspicious(self, subdomains: List[str]) -> List[Dict[str, Any]]:
        suspicious: List[Dict[str, Any]] = []
        for subdomain in subdomains:
            keywords = [k for k in self.SUSPICIOUS_KEYWORDS if k in subdomain]
            if keywords:
                suspicious.append({"subdomain": subdomain, "keywords": keywords})
        return suspicious

    def rank_subdomain_risk(
        self,
        alive_data: List[Dict[str, Any]],
        suspicious: List[Dict[str, Any]],
        takeovers: List[Dict[str, str]],
    ) -> List[Dict[str, Any]]:
        suspicious_map = {item["subdomain"]: item for item in suspicious}
        takeover_map = {item["subdomain"]: item for item in takeovers}
        ranked: List[Dict[str, Any]] = []

        for entry in alive_data:
            subdomain = entry["subdomain"]
            score = 0
            reasons: List[str] = []

            if subdomain in suspicious_map:
                score += 45
                reasons.append("Suspicious naming pattern")
            if subdomain in takeover_map:
                score += 60
                reasons.append("Takeover fingerprint matched")
            if entry.get("alive") and (entry.get("status_code") or 0) >= 500:
                score += 20
                reasons.append("Server returned 5xx status")
            if entry.get("response_time_ms") and entry["response_time_ms"] > 1500:
                score += 10
                reasons.append("Slow response time")

            score = min(score, 100)
            if score >= 75:
                level = "CRITICAL"
            elif score >= 50:
                level = "HIGH"
            elif score >= 25:
                level = "MEDIUM"
            else:
                level = "LOW"

            ranked.append(
                {
                    "subdomain": subdomain,
                    "risk_score": score,
                    "risk_level": level,
                    "reasons": reasons,
                    "status_code": entry.get("status_code"),
                    "alive": entry.get("alive"),
                    "response_time_ms": entry.get("response_time_ms"),
                }
            )

        return sorted(ranked, key=lambda x: x["risk_score"], reverse=True)

    def run(self, domain: str, wordlist_path: str) -> Dict[str, Any]:
        try:
            self._log(f"Starting subdomain module for {domain}", Fore.GREEN)
            crtsh = self.crtsh_lookup(domain)
            brute = self.brute_force(domain, wordlist_path)
            permutations = self.generate_permutations(domain, crtsh + brute)
            perm_resolved = self.resolve_subdomains(permutations)

            combined = sorted(set(crtsh + brute + list(perm_resolved.keys())))
            alive = self.check_alive(combined)
            takeover = self.check_takeover(combined)
            suspicious = self.detect_suspicious(combined)
            ranked = self.rank_subdomain_risk(alive, suspicious, takeover)

            return {
                "crtsh_subdomains": crtsh,
                "bruteforce_subdomains": brute,
                "permutation_subdomains": list(perm_resolved.keys()),
                "all_subdomains": combined,
                "alive_hosts": alive,
                "takeover_candidates": takeover,
                "suspicious_subdomains": suspicious,
                "ranked_subdomains": ranked,
            }
        except Exception as exc:
            self._log(f"Module failed: {exc}", Fore.RED)
            return {}
