import time
from datetime import datetime
from typing import Any, Dict, List

import requests
from colorama import Fore, Style

from config import get_logger


class GitHubRecon:
    def __init__(self) -> None:
        self.logger = get_logger("GitHubRecon")

    def _log(self, message: str, color: str = Fore.CYAN) -> None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"{color}[{timestamp}] [GitHubRecon] {message}{Style.RESET_ALL}")
        self.logger.info(message)

    def search_exposed_secrets(self, domain: str) -> List[Dict[str, str]]:
        queries = [f'"{domain}" password', f'"{domain}" api_key']
        url = "https://api.github.com/search/code"
        headers = {"Accept": "application/vnd.github.v3+json"}

        findings: List[Dict[str, str]] = []
        seen: set[tuple[str, str]] = set()

        for query in queries:
            try:
                self._log(f"Searching GitHub code for query: {query}")
                response = requests.get(url, headers=headers, params={"q": query}, timeout=10)
                if response.status_code != 200:
                    time.sleep(1)
                    continue

                items = response.json().get("items", [])
                for item in items:
                    repo_name = item.get("repository", {}).get("full_name", "")
                    file_path = item.get("path", "")
                    html_url = item.get("html_url", "")
                    key = (repo_name, file_path)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        {
                            "repo_name": repo_name,
                            "file_path": file_path,
                            "html_url": html_url,
                        }
                    )
            except Exception as exc:
                self._log(f"GitHub query failed: {exc}", Fore.YELLOW)
            finally:
                time.sleep(1)

        return findings

    def calculate_github_risk(self, secrets: List[Dict[str, str]]) -> Dict[str, Any]:
        score = min(100, len(secrets) * 20)
        if score <= 25:
            label = "LOW"
        elif score <= 50:
            label = "MEDIUM"
        elif score <= 75:
            label = "HIGH"
        else:
            label = "CRITICAL"
        return {"risk_score": score, "risk_label": label}

    def run(self, domain: str) -> Dict[str, Any]:
        try:
            self._log(f"Starting GitHub recon for {domain}", Fore.GREEN)
            secrets = self.search_exposed_secrets(domain)
            github_risk = self.calculate_github_risk(secrets)
            return {
                "exposed_secrets": secrets,
                "github_risk": github_risk,
                "total_secrets_found": len(secrets),
            }
        except Exception as exc:
            self._log(f"Module failed: {exc}", Fore.RED)
            return {
                "exposed_secrets": [],
                "github_risk": {"risk_score": 0, "risk_label": "LOW"},
                "total_secrets_found": 0,
            }
