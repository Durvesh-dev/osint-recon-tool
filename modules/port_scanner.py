import socket
import ssl
from datetime import timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any, Dict, List

from colorama import Fore, Style

from config import COMMON_SCAN_PORTS, get_logger


class PortScanner:
    DANGEROUS_PORTS = {
        21: "FTP - Unencrypted file transfer",
        22: "SSH - Brute force target",
        23: "Telnet - Unencrypted remote access",
        25: "SMTP - Mail relay abuse",
        3389: "RDP - Remote Desktop - Ransomware target",
        5900: "VNC - Remote Desktop",
        27017: "MongoDB - Often unauthenticated",
        6379: "Redis - Often unauthenticated",
        9200: "Elasticsearch - Data exposure risk",
        3306: "MySQL - Database exposed",
    }

    SERVICE_MAP = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        111: "RPC",
        135: "MSRPC",
        139: "NetBIOS",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        993: "IMAPS",
        995: "POP3S",
        1433: "MSSQL",
        3306: "MySQL",
        3389: "RDP",
        8080: "HTTP-ALT",
    }

    def __init__(self) -> None:
        self.logger = get_logger("PortScanner")

    def _log(self, message: str, color: str = Fore.CYAN) -> None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"{color}[{timestamp}] [PortScanner] {message}{Style.RESET_ALL}")
        self.logger.info(message)

    def _scan_port(self, ip: str, port: int, timeout: float = 0.8) -> Dict[str, Any]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            status = sock.connect_ex((ip, port))
            if status != 0:
                return {"port": port, "open": False}

            banner = ""
            try:
                sock.sendall(b"\r\n")
                banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
            except Exception:
                banner = ""

            return {
                "port": port,
                "open": True,
                "service": self.SERVICE_MAP.get(port, "Unknown"),
                "banner": banner,
                "dangerous": port in self.DANGEROUS_PORTS,
            }
        except Exception:
            return {"port": port, "open": False}
        finally:
            sock.close()

    def local_port_scan(self, ip: str, ports: List[int]) -> List[Dict[str, Any]]:
        self._log(f"Running threaded local scan on {len(ports)} ports for {ip}...")
        results: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(self._scan_port, ip, port) for port in ports]
            for future in as_completed(futures):
                item = future.result()
                if item.get("open"):
                    results.append(item)
        return sorted(results, key=lambda x: x["port"])

    def analyze_dangerous_ports(self, open_ports: List[int]) -> List[Dict[str, Any]]:
        risks = []
        for port in open_ports:
            if port in self.DANGEROUS_PORTS:
                risks.append(
                    {
                        "port": port,
                        "service": self.DANGEROUS_PORTS[port].split(" - ")[0],
                        "risk_reason": self.DANGEROUS_PORTS[port],
                    }
                )
        return risks

    def exposure_score(self, open_services: List[Dict[str, Any]], dangerous: List[Dict[str, Any]]) -> Dict[str, Any]:
        score = min(100, len(open_services) * 4 + len(dangerous) * 12)
        findings = [f"Port {d['port']}: {d['risk_reason']}" for d in dangerous]
        return {"score": score, "findings": findings}

    def check_ssl_certificate(self, domain: str) -> Dict[str, Any]:
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as secure_sock:
                    cert = secure_sock.getpeercert()

            issuer_parts = cert.get("issuer", ())
            issuer = ""
            for part in issuer_parts:
                for key, value in part:
                    if key == "organizationName":
                        issuer = value
                        break
                if issuer:
                    break

            expiry_raw = cert.get("notAfter", "")
            if expiry_raw:
                expiry_date = datetime.strptime(expiry_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                days_remaining = (expiry_date - now).days
                expires = expiry_date.strftime("%Y-%m-%d")
            else:
                days_remaining = -1
                expires = ""

            if days_remaining <= 0:
                status = "EXPIRED"
                valid = False
            elif days_remaining <= 30:
                status = "EXPIRING SOON"
                valid = True
            else:
                status = "VALID"
                valid = True

            return {
                "valid": valid,
                "issuer": issuer,
                "expires": expires,
                "days_remaining": days_remaining,
                "status": status,
            }
        except Exception:
            return {
                "valid": False,
                "issuer": "",
                "expires": "",
                "days_remaining": -1,
                "status": "UNKNOWN",
            }

    def run(self, domain: str) -> Dict[str, Any]:
        try:
            self._log(f"Starting network module for {domain}", Fore.GREEN)
            ip = socket.gethostbyname(domain)
            open_services = self.local_port_scan(ip, COMMON_SCAN_PORTS)
            open_ports = [item["port"] for item in open_services]
            dangerous_ports = self.analyze_dangerous_ports(open_ports)
            exposure = self.exposure_score(open_services, dangerous_ports)
            ssl_info = self.check_ssl_certificate(domain)

            return {
                "target_ip": ip,
                "open_ports": open_ports,
                "services": open_services,
                "dangerous_ports": dangerous_ports,
                "network_exposure": exposure,
                "ssl_info": ssl_info,
            }
        except Exception as exc:
            self._log(f"Module failed: {exc}", Fore.RED)
            return {}
