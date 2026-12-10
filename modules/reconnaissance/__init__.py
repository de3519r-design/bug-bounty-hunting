"""Reconnaissance module: DNS, HTTP probing, tech fingerprinting,
endpoint normalisation, JS endpoint extraction, scope matching.

Network functions take explicit targets and are only wired into gated
workflows by callers — importing this module performs NO network traffic.
"""
import re, socket, ssl, urllib.request, urllib.error
from urllib.parse import urlparse, parse_qsl

MODULE = {"name": "reconnaissance", "version": "1.0.0",
          "techniques": ["passive research", "HTTP requests"],
          "mode": "active",
          "permission": "HTTP probing requires a GatePass (core.permissions) for the program.",
          "evidence": "Probe results are leads; store raw metadata via modules.evidence."}

def resolve(host):
    """DNS resolution -> sorted unique IPs ([] when unresolvable)."""
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({i[4][0] for i in infos})
    except socket.gaierror:
        return []

def dns_records_hint(host):
    """Cheap record hints from stdlib only: A/AAAA via resolution, CNAME via
    gethostbyname_ex alias list. Full record types need an external tool."""
    out = {"host": host, "addresses": resolve(host), "aliases": []}
    try:
        out["aliases"] = socket.gethostbyname_ex(host)[1]
    except socket.herror:
        pass
    return out

def probe_http(url, timeout=10, user_agent=None):
    """One GET request; returns metadata dict (never raises for HTTP errors)."""
    req = urllib.request.Request(url, method="GET")
    if user_agent:
        req.add_header("User-Agent", user_agent)
    result = {"url": url, "status": None, "headers": {}, "redirect_chain": [],
              "server": None, "technologies": [], "error": None}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            result["status"] = resp.status
            result["headers"] = dict(resp.headers.items())
            result["final_url"] = resp.geturl()
    except urllib.error.HTTPError as e:
        result["status"] = e.code
        result["headers"] = dict(e.headers.items()) if e.headers else {}
        result["final_url"] = url
    except (urllib.error.URLError, OSError) as e:
        result["error"] = str(e)
        return result
    result["server"] = result["headers"].get("Server")
    result["technologies"] = fingerprint(result["headers"])
    return result

def fingerprint(headers):
    """Technology hints from response headers (evidence, not proof)."""
    tech = []
    h = {k.lower(): v for k, v in headers.items()}
    if "server" in h: tech.append("server:" + h["server"])
    if "x-powered-by" in h: tech.append("powered-by:" + h["x-powered-by"])
    if "cf-ray" in h or "cf-cache-status" in h: tech.append("cloudflare")
    if "x-vercel-id" in h: tech.append("vercel")
    if "x-amz-cf-id" in h: tech.append("cloudfront")
    if "set-cookie" in h and "laravel_session" in h["set-cookie"]: tech.append("laravel")
    if "x-drupal-cache" in h: tech.append("drupal")
    if "x-generator" in h: tech.append("generator:" + h["x-generator"])
    return tech

SECURITY_HEADERS = ("strict-transport-security", "content-security-policy",
                    "x-content-type-options", "x-frame-options",
                    "referrer-policy", "permissions-policy")

def security_header_report(headers):
    h = {k.lower() for k in headers}
    return {name: (name in h) for name in SECURITY_HEADERS}

_JS_ENDPOINT_RE = re.compile(r"""["'`](/(?:api|v\d|graphql|rest)[A-Za-z0-9_\-./{}:$]*)["'`]""")
_URL_RE = re.compile(r"""https?://[^\s"'<>]+""")

def extract_js_endpoints(source_text):
    """Extract API-looking paths from JavaScript source text."""
    found = set(_JS_ENDPOINT_RE.findall(source_text or ""))
    return sorted(found)

def extract_urls(text):
    return sorted(set(_URL_RE.findall(text or "")))

def normalise_endpoint(url):
    """Normalise an endpoint for inventory/dedupe: scheme+host lowercased,
    path kept, query params listed separately, fragment dropped."""
    p = urlparse(url)
    params = sorted({k for k, _ in parse_qsl(p.query)})
    return {"url": "%s://%s%s" % (p.scheme.lower(), p.netloc.lower(), p.path or "/"),
            "path": p.path or "/", "params": params,
            "is_api": bool(re.search(r"/(api|graphql|rest)(/|$)", p.path))}

def dedupe_endpoints(urls):
    seen, out = set(), []
    for u in urls:
        n = normalise_endpoint(u)
        key = (n["url"], tuple(n["params"]))
        if key not in seen:
            seen.add(key); out.append(n)
    return out
