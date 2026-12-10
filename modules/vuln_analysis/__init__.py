"""Vulnerability ANALYSIS modules (directive section 7, analysis form only).

Each analyser examines data the researcher already holds — response headers,
bodies, URLs, fixtures — and returns observations with a validation
procedure. There are NO destructive payloads here: no takeover, persistence,
exfiltration, or service disruption capability. An observation is a lead
until modules/validation promotes it with evidence.
"""
import re
from urllib.parse import urlparse

MODULE = {"name": "vuln_analysis", "version": "1.0.0",
          "techniques": ["manual research"],
          "mode": "local",
          "permission": "Offline analysis of held data needs no gate. Any live confirmation requires a GatePass and the per-category procedure.",
          "evidence": "Attach the exact response/fixture analysed, hashed via modules.evidence."}

def analyse_security_headers(headers):
    """Misconfiguration analysis on a held header set."""
    h = {k.lower(): v for k, v in headers.items()}
    obs = []
    if "strict-transport-security" not in h:
        obs.append({"check": "hsts", "severity_hint": "low",
                    "detail": "Strict-Transport-Security missing",
                    "validate": "Confirm the site is HTTPS-only or redirects; HSTS absence alone is usually informational."})
    csp = h.get("content-security-policy", "")
    if not csp:
        obs.append({"check": "csp", "severity_hint": "informational",
                    "detail": "Content-Security-Policy missing",
                    "validate": "Only reportable with a demonstrated script-injection context."})
    elif "unsafe-inline" in csp or "unsafe-eval" in csp:
        obs.append({"check": "csp-weak", "severity_hint": "low",
                    "detail": "CSP allows unsafe-inline/unsafe-eval",
                    "validate": "Requires a working injection PoC in the app's own pages."})
    if h.get("x-content-type-options", "").lower() != "nosniff":
        obs.append({"check": "nosniff", "severity_hint": "informational",
                    "detail": "X-Content-Type-Options is not 'nosniff'",
                    "validate": "Demonstrate MIME sniffing impact on a user-content response."})
    if "access-control-allow-origin" in h and h["access-control-allow-origin"] == "*" \
            and h.get("access-control-allow-credentials", "").lower() == "true":
        obs.append({"check": "cors-wildcard-credentials", "severity_hint": "high",
                    "detail": "CORS reflects * together with credentials",
                    "validate": "Reproduce a cross-origin credentialed read with a test account."})
    return obs

_DISCLOSURE_PATTERNS = [
    ("stack-trace", re.compile(r"(Traceback \(most recent call last\)|at [\w.$]+\([\w.]+:\d+\)|org\.springframework|System\.Exception)")),
    ("debug-page", re.compile(r"(Werkzeug Debugger|Django Debug|Whoops, looks like something went wrong)")),
    ("source-path", re.compile(r"(/home/\w+/|/var/www/|C:\\inetpub\\)")),
    ("version-banner", re.compile(r"(Apache/\d|nginx/\d|PHP/\d|Express)")),
]
def analyse_information_disclosure(body):
    obs = []
    for name, pat in _DISCLOSURE_PATTERNS:
        if pat.search(body or ""):
            obs.append({"check": name, "severity_hint": "low",
                        "detail": "Response body matches %s pattern" % name,
                        "validate": "Confirm the content is reachable unauthenticated and not public documentation."})
    return obs

def open_redirect_candidates(urls, param_names=("next", "return", "redirect", "url", "continue", "target")):
    """URLs carrying redirect-style parameters — review candidates only."""
    out = []
    for u in urls:
        q = urlparse(u).query
        names = {kv.split("=")[0] for kv in q.split("&") if "=" in kv}
        hits = names & set(param_names)
        if hits:
            out.append({"url": u, "params": sorted(hits),
                        "validate": "Confirm the app redirects to an attacker-controlled origin without a warning, using a benign destination."})
    return out

_XSS_SINKS = [r"\.innerHTML\s*=", r"document\.write\s*\(", r"dangerouslySetInnerHTML",
              r"\$\([^)]*\)\.html\s*\(", r"eval\s*\("]
def xss_source_review(source_text):
    """Static review of held JS/HTML source for dangerous sinks. A sink is a
    review lead; it is exploitable only with a demonstrated data flow."""
    return [{"sink": pat, "validate": "Trace an attacker-controlled source to this sink and reproduce with the program's PoC convention (e.g. alert(document.domain)) on a test account."}
            for pat in _XSS_SINKS if re.search(pat, source_text or "")]

def sqli_review_notes():
    return {"method": "Manual, error/behaviour-based review of held query construction code and test-account inputs.",
            "prohibited": "No automated dumping, no data extraction; sqlmap only through the gate where the program allows it.",
            "validate": "Demonstrate a boolean/time differential on the researcher's own test records only."}

def ssrf_review_notes():
    return {"method": "Review URL-fetching features against the program's SSRF rules using researcher-controlled endpoints.",
            "prohibited": "No access to cloud metadata or internal services beyond what the program explicitly allows; stop at the first proof of fetch control.",
            "validate": "Show the server fetched a researcher-controlled URL (log hit) — that alone is the PoC."}

CATEGORIES = {
    "xss": "Cross-site scripting — source review + PoC-convention validation",
    "sqli": "SQL injection — manual differential review on own records",
    "ssrf": "SSRF — controlled-endpoint fetch proof only",
    "path-traversal": "Review file-path parameters against canonicalisation, on test files only",
    "information-disclosure": "Pattern analysis on held responses (analyse_information_disclosure)",
    "security-misconfiguration": "Header/config analysis (analyse_security_headers)",
    "open-redirect": "Redirect-parameter candidate review (open_redirect_candidates)",
    "file-upload": "Review upload validation with benign test files on test accounts only",
    "command-injection": "Code review of held source for shell construction; no live exploitation",
    "idor-bola-bfla": "See modules/authz ownership cases + modules/api_research bola_candidates",
    "privilege-escalation": "Role-matrix diffing in modules/authz",
    "tenant-isolation": "Cross-tenant cases with program-issued tenants only",
    "tls": "Certificate/transport review via scripts/analysis/tls_analyzer.py on held or gated targets",
}
