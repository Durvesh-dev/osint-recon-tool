# OSINT Recon Tool - Detailed Member-Wise Context (Viva + Report Ready)

## 1. Project in One Line
This project is an API-free OSINT reconnaissance platform that collects publicly accessible security signals for a target domain, converts them into module-level risk scores, and generates actionable HTML/PDF reports with a live progress UI.

## 2. Why This Project Matters (Concept)
Organizations expose security signals in many places: DNS, subdomains, public web pages, open ports, and public code repositories. Individually, these signals are noisy. This project consolidates them into a single explainable threat score and recommendations.

Core idea:
1. Collect public data.
2. Normalize signals.
3. Score risk with a weighted model.
4. Present findings in analyst-friendly format.

## 3. System Architecture Overview
Pipeline order (main orchestration):
1. WhoisDNS
2. SubdomainEnum
3. EmailHarvester
4. CredentialCheck
5. PortScanner
6. GitHubRecon
7. ThreatScore
8. ReportGenerator (HTML and PDF)

Execution entry points:
- CLI: main.py
- Web UI: ui/app.py

## 4. Inputs, Outputs, and Artifacts
Input:
- Target domain (example: example.org)

Primary outputs:
- Structured in-memory result bundle by module
- HTML report in output/reports
- PDF report in output/reports
- Runtime logs in output/logs/osint.log

## 5. Member-Wise Detailed Module Ownership

==================================================
MEMBER 1: Domain and DNS Intelligence
Owns: modules/whois_dns.py
==================================================

A) Conceptual role
This module establishes foundational trust and email security posture for the domain. It answers:
- Who owns or manages this domain?
- How is DNS configured?
- Is mail authentication (SPF/DMARC) secure?

B) Implementation logic in code
1. WHOIS collection:
- Fetches registrar, creation date, expiration date, org, country when available.

2. DNS record collection:
- Resolves A, MX, TXT, NS, CNAME, SOA.
- Handles resolution errors without crashing the scan.

3. SPF and DMARC analysis:
- Detects SPF existence and checks risky patterns.
- Detects DMARC existence and policy strength.
- Flags weak policy configurations.

4. Reverse IP enrichment:
- Uses resolved IP for reverse ownership/intel context.

5. DNS risk scoring:
- Converts findings into normalized 0-100 score.
- Produces machine-usable findings list used later by ThreatScore.

C) Important data contract
Output keys:
- whois
- dns
- reverse_ip
- spf_dmarc
- dns_security

D) Viva points (likely questions)
1. Why SPF/DMARC are security-critical?
2. How do you score weak DNS posture?
3. What if WHOIS fields are missing or redacted?

E) Suggested answer style
"This module provides baseline identity and mail security posture. Even if other modules fail, DNS findings alone can indicate phishing and spoofing risk."


==================================================
MEMBER 2: Subdomain Discovery and Surface Risk
Owns: modules/subdomain_enum.py
==================================================

A) Conceptual role
This module maps external attack surface by discovering subdomains and ranking their exposure risk.

B) Implementation logic in code
1. Multi-source discovery:
- crt.sh lookup for certificate transparency-based discovery.
- Wordlist bruteforce for common hostnames.
- Prefix permutations generated from discovered labels.

2. Reliability logic:
- HTTP retry with backoff for crt.sh timeouts.
- Graceful degradation: if crt.sh fails, module continues with other methods.

3. DNS resolution at scale:
- ThreadPoolExecutor for parallel resolution.
- Resolver timeout and lifetime limits for predictable behavior.

4. Liveness and risk signals:
- Probes HTTP/HTTPS availability.
- Captures status code and response time.
- Flags suspicious hostnames (admin, internal, dev, staging, etc.).

5. Takeover heuristics:
- Checks provider patterns in CNAME.
- Looks for known error fingerprints indicating possible orphaned integrations.

6. Ranking:
- Produces risk_score and risk_level per subdomain.
- Includes reasons for explainability.

C) Important data contract
Output keys:
- crtsh_subdomains
- bruteforce_subdomains
- permutation_subdomains
- all_subdomains
- alive_hosts
- takeover_candidates
- suspicious_subdomains
- ranked_subdomains

D) Why counts vary between runs
- External source latency (crt.sh)
- DNS and host responsiveness changes
- OSINT sources are inherently non-deterministic

E) Viva points
1. Why combine multiple discovery techniques?
2. Why use retries and bounded DNS timeout?
3. Is takeover detection definitive?

F) Suggested answer style
"The module prioritizes coverage first, then confidence ranking. It is OSINT-based risk indication, not exploit confirmation."


==================================================
MEMBER 3: Email Intelligence and Credential Risk
Owns: modules/email_harvester.py and modules/credential_check.py
==================================================

A) Conceptual role
This ownership turns public people-contact exposure into credential risk intelligence.

Part 1: EmailHarvester

B) Implementation logic (email_harvester.py)
1. Crawl strategy:
- Seeds with home/contact/about URLs.
- Traverses internal links only.
- Uses depth control.

2. Runtime guardrails:
- MAX_PAGES and MAX_QUEUE prevent uncontrolled crawl expansion.

3. Content parsing:
- Parses HTML-like content robustly.
- Handles XML-like pages safely with warning suppression.
- Avoids strict XML fallback that can hang on malformed feeds.

4. Extraction:
- Regex extraction of domain-scoped emails.
- Person-name pattern extraction.
- Email occurrence counting per crawl.

5. Exposure scoring:
- Role-based mailbox emphasis (admin, security, hr, support, etc.).
- High-risk mailbox identification.
- Exposure score normalization.

Part 2: CredentialCheck

C) Implementation logic (credential_check.py)
1. Simulated risk model:
- Predictability scoring for local-part patterns.
- Entropy scoring for complexity.
- Privileged role weighting.
- Page-occurrence weighting.

2. Output:
- Severity label per email.
- Human-readable reasoning.
- Simulated breach context.

D) Important data contracts
EmailHarvester output keys:
- emails
- employee_names
- generated_patterns
- role_based_emails
- high_risk_emails
- exposure_score
- visited_pages
- email_occurrences
- total_count

CredentialCheck output:
- dict keyed by email with severity, risk_score, predictability_score, entropy, simulated_breaches, reasoning, page_occurrences

E) Viva points
1. Why simulate credential risk without breach APIs?
2. How do crawl caps improve stability?
3. Why separate harvesting and risk modules?

F) Suggested answer style
"Harvesting provides observable data; credential module converts it into interpretable risk using transparent heuristics."


==================================================
MEMBER 4: Network and Transport Security Exposure
Owns: modules/port_scanner.py
==================================================

A) Conceptual role
This module evaluates remote network attack surface and TLS hygiene.

B) Implementation logic in code
1. Host resolution:
- Resolves target domain to IP.

2. Port scan:
- Threaded socket scanning on curated common ports.
- Captures open ports, basic service mapping, and optional banners.

3. Dangerous port analysis:
- Uses predefined risk map to classify exposure severity.

4. Exposure scoring:
- Combines count of open and dangerous ports into normalized network score.

5. SSL certificate check:
- Validity status
- Issuer extraction
- Expiry date and days remaining
- Expired/expiring-soon/valid categorization

C) Important data contract
Output keys:
- target_ip
- open_ports
- services
- dangerous_ports
- network_exposure
- ssl_info

D) Viva points
1. Why only common ports, not full 1-65535?
2. Why banner data can be noisy?
3. How SSL status impacts security posture?

E) Suggested answer style
"Module is tuned for practical recon speed and high-signal exposure indicators instead of deep intrusive scanning."


==================================================
MEMBER 5: GitHub OSINT, Threat Aggregation, Reporting, and UI
Owns: modules/github_recon.py, modules/threat_score.py, main.py, report/report_generator.py, report/templates/report.html, ui/app.py
==================================================

A) Conceptual role
This ownership connects all module outputs into final decision-ready intelligence for users and evaluators.

Part 1: GitHubRecon

B) Implementation logic (github_recon.py)
1. Query model:
- Runs domain-linked secret-indicator queries.

2. API response handling:
- Deduplicates repository/file hits.
- Converts findings into github_risk score and label.

3. Caveat:
- Findings are indicators, not guaranteed active secrets.

Part 2: ThreatScore

C) Implementation logic (threat_score.py)
1. Reads normalized sub-scores from all modules.
2. Applies weighted model:
- dns_risk: 0.18
- subdomain_risk: 0.18
- email_exposure: 0.18
- credential_risk: 0.18
- network_exposure: 0.18
- github_risk: 0.10

3. Produces:
- Final score
- Label (LOW, MEDIUM, HIGH, CRITICAL)
- Breakdown
- Reasoning
- Recommendations

Part 3: Orchestration and delivery

D) main.py responsibilities
1. Validates domain format.
2. Runs complete 7-step pipeline.
3. Ensures module failure isolation.
4. Emits summary metrics.

E) report/report_generator.py responsibilities
1. Render HTML via Jinja2 template.
2. PDF fallback chain:
- WeasyPrint (primary)
- Edge headless print-to-pdf (high-fidelity fallback)
- Structured FPDF (final fallback)

F) report/templates/report.html responsibilities
1. Converts raw JSON-like outputs into analyst-friendly report sections.
2. Includes summary cards, tables, findings, chart, and recommendations.

G) ui/app.py responsibilities
1. Starts scans from browser.
2. Emits live progress via SocketIO.
3. Serves report/html/pdf/json endpoints.
4. Resolves report paths safely to avoid 500 errors.

H) Viva points
1. Why weighted model, not single-module score?
2. Why multi-layer PDF fallback?
3. How do you maintain explainability?

I) Suggested answer style
"This member owns the intelligence fusion layer, which transforms module outputs into decisions and evidence artifacts."


## 6. Cross-Module Data Flow (Important for Faculty Questions)
1. Domain string enters main.py.
2. Each module writes structured output into results bundle.
3. ThreatScore consumes module outputs and computes final risk.
4. ReportGenerator receives all results plus threat score.
5. UI and CLI both present same core findings.

## 7. Error Handling and Resilience Model
1. Module-level try/except in pipeline to avoid full-scan crash.
2. External dependency uncertainty handled with retry/backoff and safe fallbacks.
3. Report generation has multi-engine fallback chain.
4. UI route file-path normalization prevents serving errors.

## 8. Known Limitations (Say Clearly in Viva)
1. OSINT data sources are dynamic, so results can vary between runs.
2. GitHub and subdomain findings are indicators and require analyst validation.
3. UI scan state is in-memory and not persisted after restart.
4. This is reconnaissance and risk assessment, not exploit execution.

## 9. Faculty-Facing Summary
If asked "What is the novelty?":
- API-free multi-source OSINT with explainable weighted scoring and robust report delivery.

If asked "What is practical value?":
- Quickly provides security posture snapshot, highlights likely risks, and suggests prioritized remediation.

If asked "What did your team contribute technically?":
- Modular ownership, reliability hardening, performance controls, and presentation-ready reporting pipeline.

## 10. Commands for Demo
CLI:
- c:/Users/ASUS/CNS_MP/.venv/Scripts/python.exe main.py example.org

UI:
- c:/Users/ASUS/CNS_MP/.venv/Scripts/python.exe ui/app.py
- Open http://127.0.0.1:5000

## 11. File Map (for Presentation)
- Orchestration: main.py
- Config and logging: config.py
- Modules:
  - modules/whois_dns.py
  - modules/subdomain_enum.py
  - modules/email_harvester.py
  - modules/credential_check.py
  - modules/port_scanner.py
  - modules/github_recon.py
  - modules/threat_score.py
- Reports:
  - report/report_generator.py
  - report/templates/report.html
- UI:
  - ui/app.py
  - ui/templates/index.html
  - ui/templates/result.html
  - ui/static/style.css

## 12. Suggested Viva Delivery Sequence (5 Members)
1. Member 1: Domain and DNS baseline
2. Member 2: Surface discovery and subdomain risk
3. Member 3: Email and credential exposure model
4. Member 4: Network and TLS exposure
5. Member 5: GitHub signal, fused threat scoring, report and UI integration

This sequence mirrors the real execution flow and sounds coherent to evaluators.
