from datetime import datetime
import re
from typing import Any, Dict, List
from colorama import Fore, Style

from config import get_logger


class CredentialCheck:
    SIMULATED_BREACH_TYPES = [
        {"name": "CredentialStuffingDump", "impact": "Passwords", "weight": 35},
        {"name": "MarketingListLeak", "impact": "Emails", "weight": 15},
        {"name": "SupportPortalExposure", "impact": "Phone numbers", "weight": 20},
        {"name": "FinanceSystemLeak", "impact": "Financial metadata", "weight": 30},
    ]
    PRIVILEGED_ROLES = ["admin", "security", "it", "finance", "ceo", "hr"]

    def __init__(self) -> None:
        self.logger = get_logger("CredentialCheck")

    def _log(self, message: str, color: str = Fore.CYAN) -> None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"{color}[{timestamp}] [CredentialCheck] {message}{Style.RESET_ALL}")
        self.logger.info(message)

    def _email_entropy(self, local_part: str) -> float:
        if not local_part:
            return 0.0
        unique_chars = len(set(local_part))
        return unique_chars / len(local_part)

    def _predictability_score(self, local_part: str) -> int:
        score = 0
        if re.match(r"^[a-z]+\.[a-z]+$", local_part):
            score += 15
        if local_part in {"admin", "support", "security", "it", "info"}:
            score += 30
        if any(ch.isdigit() for ch in local_part):
            score += 8
        entropy = self._email_entropy(local_part)
        if entropy < 0.45:
            score += 20
        return min(score, 40)

    def _simulate_breaches(self, email: str, page_occurrences: int) -> List[Dict[str, Any]]:
        local_part = email.split("@")[0]
        index_seed = sum(ord(ch) for ch in local_part) % len(self.SIMULATED_BREACH_TYPES)
        selected = [self.SIMULATED_BREACH_TYPES[index_seed]]
        if page_occurrences > 2:
            selected.append(self.SIMULATED_BREACH_TYPES[(index_seed + 1) % len(self.SIMULATED_BREACH_TYPES)])
        return selected

    def classify_email(self, email: str, page_occurrences: int) -> Dict[str, Any]:
        local_part = email.split("@")[0].lower()
        privileged = any(role in local_part for role in self.PRIVILEGED_ROLES)
        predictability = self._predictability_score(local_part)
        entropy = round(self._email_entropy(local_part), 3)
        simulated = self._simulate_breaches(email, page_occurrences)

        score = predictability + sum(item["weight"] for item in simulated) // 4
        if privileged:
            score += 30
        if page_occurrences >= 3:
            score += 15

        score = min(100, score)
        if score >= 75:
            severity = "CRITICAL"
        elif score >= 55:
            severity = "HIGH"
        elif score >= 30:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        reasons = []
        if privileged:
            reasons.append("Privileged or sensitive role-based mailbox")
        if page_occurrences >= 3:
            reasons.append("Email appears repeatedly across pages")
        if entropy < 0.45:
            reasons.append("Low-entropy local part suggests predictable naming")
        if predictability >= 20:
            reasons.append("Email pattern is easy to guess for phishing campaigns")
        if not reasons:
            reasons.append("No strong exposure indicators found in simulation")

        return {
            "severity": severity,
            "risk_score": score,
            "predictability_score": predictability,
            "entropy": entropy,
            "simulated_breaches": simulated,
            "reasoning": reasons,
        }

    def run(self, emails: List[str], page_hits: Dict[str, int] | None = None) -> Dict[str, Dict[str, Any]]:
        results: Dict[str, Dict[str, Any]] = {}

        try:
            self._log("Starting credential exposure module", Fore.GREEN)
            page_hits = page_hits or {}
            for email in emails:
                hits = page_hits.get(email, 1)
                classification = self.classify_email(email, hits)

                results[email] = {
                    "severity": classification["severity"],
                    "risk_score": classification["risk_score"],
                    "predictability_score": classification["predictability_score"],
                    "entropy": classification["entropy"],
                    "simulated_breaches": classification["simulated_breaches"],
                    "reasoning": classification["reasoning"],
                    "page_occurrences": hits,
                }

            return results
        except Exception as exc:
            self._log(f"Module failed: {exc}", Fore.RED)
            return {}
