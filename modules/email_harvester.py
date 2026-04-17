import re
import warnings
from datetime import datetime
from urllib.parse import urljoin, urlparse
from typing import Any, Dict, List, Set

import requests
from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning
from colorama import Fore, Style

from config import get_logger


class EmailHarvester:
    ROLE_KEYWORDS = ["admin", "support", "security", "it", "helpdesk", "noreply", "billing", "hr"]
    MAX_PAGES = 40
    MAX_QUEUE = 250

    def __init__(self) -> None:
        self.logger = get_logger("EmailHarvester")

    def _log(self, message: str, color: str = Fore.CYAN) -> None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"{color}[{timestamp}] [EmailHarvester] {message}{Style.RESET_ALL}")
        self.logger.info(message)

    def _safe_get(self, url: str) -> tuple[str, str]:
        headers = {"User-Agent": "Mozilla/5.0 (OSINT Recon Academic Tool)"}
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code >= 400:
            return "", ""
        content_type = response.headers.get("Content-Type", "")
        return response.text, content_type

    def _is_xml_content(self, html: str, content_type: str) -> bool:
        ctype = (content_type or "").lower()
        if "xml" in ctype or "rss" in ctype or "atom" in ctype:
            return True
        sample = (html or "").lstrip()[:200].lower()
        return sample.startswith("<?xml")

    def _make_soup(self, html: str, content_type: str) -> BeautifulSoup:
        if self._is_xml_content(html, content_type):
            try:
                # Parse XML-like content with the HTML parser but suppress XML-as-HTML warnings.
                # This is faster and avoids hangs seen with strict XML parsing on malformed feeds.
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", XMLParsedAsHTMLWarning)
                    return BeautifulSoup(html, "lxml")
            except Exception:
                return BeautifulSoup(html, "html.parser")
        try:
            return BeautifulSoup(html, "lxml")
        except Exception:
            return BeautifulSoup(html, "html.parser")

    def _extract_internal_links(self, base_url: str, html: str, content_type: str, domain: str) -> List[str]:
        soup = self._make_soup(html, content_type)
        links = []
        for tag in soup.find_all("a", href=True):
            href = tag.get("href", "").strip()
            abs_url = urljoin(base_url, href)
            parsed = urlparse(abs_url)
            if parsed.scheme in {"http", "https"} and parsed.netloc.endswith(domain):
                links.append(abs_url)
        return sorted(set(links))

    def _extract_emails(self, text: str, domain: str) -> Set[str]:
        pattern = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
        found = {e.lower() for e in pattern.findall(text)}
        return {e for e in found if e.endswith(f"@{domain.lower()}")}

    def _extract_names(self, text: str) -> List[str]:
        pattern = re.compile(r"\b([A-Z][a-z]{2,}\s+[A-Z][a-z]{2,})\b")
        names = set(pattern.findall(text))
        return sorted(names)

    def crawl_site(self, domain: str, depth: int = 2) -> Dict[str, Any]:
        seeds = [f"https://{domain}", f"http://{domain}", f"https://{domain}/contact", f"https://{domain}/about"]
        visited: Set[str] = set()
        queue = [(url, 0) for url in seeds]

        all_emails: Set[str] = set()
        employee_names: Set[str] = set()
        email_occurrences: Dict[str, int] = {}
        page_count = 0

        while queue and page_count < self.MAX_PAGES:
            current_url, current_depth = queue.pop(0)
            if current_url in visited or current_depth > depth:
                continue
            visited.add(current_url)

            try:
                html, content_type = self._safe_get(current_url)
                if not html:
                    continue

                page_count += 1
                soup = self._make_soup(html, content_type)
                text = soup.get_text(" ", strip=True)
                page_emails = self._extract_emails(text, domain)
                all_emails.update(page_emails)
                for email in page_emails:
                    email_occurrences[email] = email_occurrences.get(email, 0) + 1
                employee_names.update(self._extract_names(text))

                links = self._extract_internal_links(current_url, html, content_type, domain)
                for link in links:
                    if link not in visited and current_depth + 1 <= depth:
                        if len(queue) < self.MAX_QUEUE:
                            queue.append((link, current_depth + 1))
            except Exception:
                continue

        if page_count >= self.MAX_PAGES:
            self._log(f"Crawl page cap reached ({self.MAX_PAGES}); limiting crawl for speed.", Fore.YELLOW)

        return {
            "visited_pages": sorted(visited),
            "page_count": page_count,
            "emails": sorted(all_emails),
            "email_occurrences": email_occurrences,
            "employee_names": sorted(employee_names),
        }

    def generate_email_patterns(self, domain: str, employee_names: List[str]) -> List[str]:
        patterns: Set[str] = set()
        for full_name in employee_names:
            parts = full_name.lower().split()
            if len(parts) < 2:
                continue
            first = parts[0]
            last = parts[-1]
            patterns.add(f"{first}@{domain}")
            patterns.add(f"{first}.{last}@{domain}")
        return sorted(patterns)

    def classify_email_exposure(self, emails: List[str]) -> Dict[str, Any]:
        role_based = [email for email in emails if any(k in email.split("@")[0] for k in self.ROLE_KEYWORDS)]
        high_risk = [email for email in emails if email.split("@")[0] in {"admin", "security", "it", "ceo", "finance"}]

        score = min(100, len(role_based) * 8 + len(high_risk) * 10 + len(emails) * 2)
        return {
            "role_based_emails": sorted(role_based),
            "high_risk_emails": sorted(high_risk),
            "exposure_score": score,
        }

    def run(self, domain: str) -> Dict[str, Any]:
        try:
            self._log(f"Starting email harvester for {domain}", Fore.GREEN)
            crawl_data = self.crawl_site(domain, depth=2)
            harvested_emails = crawl_data.get("emails", [])
            employee_names = crawl_data.get("employee_names", [])
            generated_patterns = self.generate_email_patterns(domain, employee_names)
            exposure = self.classify_email_exposure(harvested_emails)

            return {
                "emails": harvested_emails,
                "employee_names": employee_names,
                "generated_patterns": generated_patterns,
                "role_based_emails": exposure["role_based_emails"],
                "high_risk_emails": exposure["high_risk_emails"],
                "exposure_score": exposure["exposure_score"],
                "visited_pages": crawl_data.get("visited_pages", []),
                "email_occurrences": crawl_data.get("email_occurrences", {}),
                "total_count": len(harvested_emails),
            }
        except Exception as exc:
            self._log(f"Module failed: {exc}", Fore.RED)
            return {
                "emails": [],
                "employee_names": [],
                "generated_patterns": [],
                "role_based_emails": [],
                "high_risk_emails": [],
                "exposure_score": 0,
                "visited_pages": [],
                "email_occurrences": {},
                "total_count": 0,
            }
