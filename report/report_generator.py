import os
import shutil
import subprocess
import tempfile
import textwrap
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from jinja2 import Environment, FileSystemLoader
from fpdf import FPDF


class ReportGenerator:
    def __init__(self, output_dir: str = "output/reports/") -> None:
        self.output_dir = output_dir
        template_dir = os.path.join(os.path.dirname(__file__), "templates")
        self.env = Environment(loader=FileSystemLoader(template_dir))

    def generate_html(
        self,
        domain: str,
        all_results: Dict[str, Any],
        threat_data: Dict[str, Any],
        output_path: str,
    ) -> str:
        template = self.env.get_template("report.html")
        rendered = template.render(
            domain=domain,
            scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            results=all_results,
            threat=threat_data,
        )

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(rendered)

        return output_path

    def generate_pdf(self, html_path: str, output_path: str) -> str:
        return self.generate_pdf_with_fallback(html_path, output_path)

    def _write_wrapped(self, pdf: FPDF, text: str, line_height: int = 6) -> None:
        safe = (text or "").replace("\t", " ").replace("\r", " ")
        safe = safe.encode("latin-1", errors="replace").decode("latin-1")
        chunks = textwrap.wrap(
            safe,
            width=100,
            break_long_words=True,
            break_on_hyphens=False,
        )
        if not chunks:
            pdf.multi_cell(190, line_height, " ")
            return
        for chunk in chunks:
            pdf.multi_cell(190, line_height, chunk)

    def _generate_structured_fallback_pdf(
        self,
        output_path: str,
        domain: str,
        all_results: Dict[str, Any],
        threat_data: Dict[str, Any],
    ) -> str:
        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=12)
        pdf.add_page()

        pdf.set_font("Helvetica", "B", 16)
        pdf.cell(0, 10, "OSINT Reconnaissance Report", ln=True)

        pdf.set_font("Helvetica", size=11)
        pdf.cell(0, 8, f"Target: {domain}", ln=True)
        pdf.cell(0, 8, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True)
        pdf.cell(
            0,
            8,
            f"Threat Score: {threat_data.get('score', 0)} ({threat_data.get('label', 'LOW')})",
            ln=True,
        )
        pdf.ln(2)

        def section(title: str) -> None:
            pdf.set_font("Helvetica", "B", 13)
            pdf.cell(0, 9, title, ln=True)
            pdf.set_font("Helvetica", size=10)

        section("Executive Summary")
        sub_count = len(all_results.get("subdomain_enum", {}).get("all_subdomains", []))
        email_count = all_results.get("email_harvester", {}).get("total_count", 0)
        open_ports = len(all_results.get("port_scanner", {}).get("open_ports", []))
        github_secrets = all_results.get("github", {}).get("total_secrets_found", 0)
        pdf.multi_cell(
            0,
            6,
            (
                f"Subdomains: {sub_count} | Emails: {email_count} | "
                f"Open Ports: {open_ports} | GitHub Secrets: {github_secrets}"
            ),
        )

        section("Top Findings")
        findings = threat_data.get("reasoning", [])[:8]
        if findings:
            for item in findings:
                self._write_wrapped(pdf, f"- {item}")
        else:
            self._write_wrapped(pdf, "- No major critical findings detected")

        section("DNS Security")
        dns_sec = all_results.get("whois_dns", {}).get("dns_security", {})
        self._write_wrapped(pdf, f"DNS Risk Score: {dns_sec.get('score', 0)}")
        for item in dns_sec.get("findings", [])[:6]:
            self._write_wrapped(pdf, f"- {item}")

        section("Network Exposure")
        ssl_info = all_results.get("port_scanner", {}).get("ssl_info", {})
        if ssl_info:
            self._write_wrapped(
                pdf,
                (
                    f"SSL: {ssl_info.get('status', 'UNKNOWN')} | "
                    f"Issuer: {ssl_info.get('issuer', 'N/A')} | "
                    f"Expires: {ssl_info.get('expires', 'N/A')}"
                ),
            )
        dangerous_ports = all_results.get("port_scanner", {}).get("dangerous_ports", [])[:8]
        if dangerous_ports:
            for item in dangerous_ports:
                self._write_wrapped(pdf, f"- Port {item.get('port')}: {item.get('risk_reason', '')}")
        else:
            self._write_wrapped(pdf, "- No dangerous ports detected")

        section("Recommendations")
        recs = threat_data.get("recommendations", [])
        if recs:
            for index, rec in enumerate(recs[:12], start=1):
                self._write_wrapped(pdf, f"{index}. {rec}")
        else:
            self._write_wrapped(pdf, "1. Continue periodic monitoring and hardening.")

        pdf.ln(3)
        pdf.set_font("Helvetica", "I", 9)
        self._write_wrapped(
            pdf,
            "For authorized security testing only. This analysis is based on publicly available data and simulated intelligence models.",
            line_height=5,
        )

        pdf.output(output_path)
        return output_path

    def _generate_pdf_with_edge(self, html_path: str, output_path: str) -> str | None:
        edge_candidates = [
            shutil.which("msedge"),
            shutil.which("msedge.exe"),
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        ]

        edge_path = next((path for path in edge_candidates if path and os.path.exists(path)), None)
        if not edge_path:
            return None

        html_file_uri = Path(os.path.abspath(html_path)).as_uri()
        user_data_dir = tempfile.mkdtemp(prefix="osint_edge_pdf_")
        try:
            cmd = [
                edge_path,
                "--headless=new",
                "--disable-gpu",
                "--no-pdf-header-footer",
                "--allow-file-access-from-files",
                "--virtual-time-budget=12000",
                f"--user-data-dir={user_data_dir}",
                f"--print-to-pdf={os.path.abspath(output_path)}",
                html_file_uri,
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
            if result.returncode == 0 and os.path.exists(output_path) and os.path.getsize(output_path) > 0:
                return output_path
            return None
        except Exception:
            return None
        finally:
            shutil.rmtree(user_data_dir, ignore_errors=True)

    def generate_pdf_with_fallback(
        self,
        html_path: str,
        output_path: str,
        domain: str = "",
        all_results: Dict[str, Any] | None = None,
        threat_data: Dict[str, Any] | None = None,
    ) -> str:
        try:
            # Import lazily so missing native libs don't break module import time.
            from weasyprint import HTML

            HTML(filename=html_path).write_pdf(output_path)
            return output_path
        except Exception:
            # Edge headless preserves HTML layout closely without native WeasyPrint deps.
            edge_pdf = self._generate_pdf_with_edge(html_path, output_path)
            if edge_pdf:
                return edge_pdf

            # Final fallback avoids low-quality plain-text extraction.
            return self._generate_structured_fallback_pdf(
                output_path,
                domain,
                all_results or {},
                threat_data or {},
            )
        return output_path

    def run(self, domain: str, all_results: Dict[str, Any], threat_data: Dict[str, Any]) -> Dict[str, str]:
        os.makedirs(self.output_dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base = f"{domain}_{stamp}"

        html_path = os.path.join(self.output_dir, f"{base}.html")
        pdf_path = os.path.join(self.output_dir, f"{base}.pdf")

        self.generate_html(domain, all_results, threat_data, html_path)
        self.generate_pdf_with_fallback(html_path, pdf_path, domain, all_results, threat_data)

        return {
            "html_path": html_path,
            "pdf_path": pdf_path,
        }
