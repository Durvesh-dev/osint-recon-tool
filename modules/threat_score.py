from datetime import datetime
from typing import Any, Dict, List

from colorama import Fore, Style

from config import get_logger


class ThreatScore:
    WEIGHTS = {
        "dns_risk": 0.18,
        "subdomain_risk": 0.18,
        "email_exposure": 0.18,
        "credential_risk": 0.18,
        "network_exposure": 0.18,
        "github_risk": 0.10,
    }

    def __init__(self) -> None:
        self.logger = get_logger("ThreatScore")

    def _log(self, message: str, color: str = Fore.CYAN) -> None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"{color}[{timestamp}] [ThreatScore] {message}{Style.RESET_ALL}")
        self.logger.info(message)

    def calculate(self, all_results: Dict[str, Any]) -> Dict[str, Any]:
        dns_score = all_results.get("whois_dns", {}).get("dns_security", {}).get("score", 0)

        ranked_subdomains = all_results.get("subdomain_enum", {}).get("ranked_subdomains", [])
        if ranked_subdomains:
            subdomain_score = int(sum(item.get("risk_score", 0) for item in ranked_subdomains[:10]) / min(10, len(ranked_subdomains)))
        else:
            subdomain_score = 0

        email_score = all_results.get("email_harvester", {}).get("exposure_score", 0)

        credential_results = all_results.get("credential_check", {})
        credential_scores = [entry.get("risk_score", 0) for entry in credential_results.values()]
        credential_score = int(sum(credential_scores) / len(credential_scores)) if credential_scores else 0

        network_score = all_results.get("port_scanner", {}).get("network_exposure", {}).get("score", 0)
        github_score = all_results.get("github", {}).get("github_risk", {}).get("risk_score", 0)

        normalized_breakdown = {
            "dns_risk": dns_score,
            "subdomain_risk": subdomain_score,
            "email_exposure": email_score,
            "credential_risk": credential_score,
            "network_exposure": network_score,
            "github_risk": github_score,
        }

        weighted_score = 0.0
        for key, weight in self.WEIGHTS.items():
            weighted_score += normalized_breakdown[key] * weight

        score = min(100, round(weighted_score))

        if score <= 25:
            label, color = "LOW", "green"
        elif score <= 50:
            label, color = "MEDIUM", "yellow"
        elif score <= 75:
            label, color = "HIGH", "orange"
        else:
            label, color = "CRITICAL", "red"

        return {
            "score": score,
            "label": label,
            "color": color,
            "breakdown": normalized_breakdown,
            "weighted_model": self.WEIGHTS,
        }

    def generate_recommendations(self, all_results: Dict[str, Any], score_data: Dict[str, Any]) -> List[str]:
        recommendations = []

        reasons = []

        whois_dns = all_results.get("whois_dns", {}).get("dns_security", {})
        for finding in whois_dns.get("findings", []):
            recommendations.append(f"DNS hardening: {finding}.")
            reasons.append(finding)

        dangerous = all_results.get("port_scanner", {}).get("dangerous_ports", [])
        for port in dangerous:
            if port.get("port") == 3389:
                recommendations.append("Close RDP port 3389 or restrict access to VPN only.")
                reasons.append("RDP exposed")
            if port.get("port") == 23:
                recommendations.append("Disable Telnet and migrate to SSH with key-based authentication.")
                reasons.append("Telnet exposed")

        for email, data in all_results.get("credential_check", {}).items():
            if data.get("severity") in {"HIGH", "CRITICAL"}:
                recommendations.append(f"Rotate credentials and enforce phishing-resistant MFA for {email}.")
                reasons.append(f"High credential risk for {email}")

        for finding in all_results.get("subdomain_enum", {}).get("takeover_candidates", []):
            sub = finding.get("subdomain", "unknown")
            recommendations.append(f"Investigate possible subdomain takeover on {sub}.")
            reasons.append(f"Potential takeover on {sub}")

        github_total = all_results.get("github", {}).get("total_secrets_found", 0)
        if github_total > 0:
            recommendations.append("Critical: Potential secrets exposed on GitHub. Rotate credentials immediately.")
            reasons.append("Potential GitHub secret exposure detected")

        if score_data.get("score", 0) >= 76:
            recommendations.append("Prioritize a full security hardening sprint within 7 days.")

        if not recommendations:
            recommendations.append("No critical findings detected; continue periodic monitoring and patch management.")

        score_data["reasoning"] = reasons[:12]
        return recommendations

    def run(self, all_results: Dict[str, Any]) -> Dict[str, Any]:
        try:
            self._log("Calculating risk score...", Fore.GREEN)
            score_data = self.calculate(all_results)
            recommendations = self.generate_recommendations(all_results, score_data)
            score_data["recommendations"] = recommendations
            return score_data
        except Exception as exc:
            self._log(f"Module failed: {exc}", Fore.RED)
            return {
                "score": 0,
                "label": "LOW",
                "color": "green",
                "breakdown": {},
                "recommendations": [],
            }
