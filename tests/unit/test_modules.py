import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
RESULTS = []
def record(name, ok, detail=""):
    RESULTS.append((name, ok))
    print("%-4s %-40s %s" % ("PASS" if ok else "FAIL", name, detail))
def finish(suite):
    bad = [n for n, ok in RESULTS if not ok]
    print("%s: %d/%d PASS" % (suite, len(RESULTS) - len(bad), len(RESULTS)))
    return 1 if bad else 0

import base64, json
from modules.reconnaissance import extract_js_endpoints, dedupe_endpoints, fingerprint, security_header_report
from modules.api_research import parse_openapi, auth_mechanisms, unauthenticated_endpoints, bola_candidates, excessive_data_flags
from modules.authz import analyse_jwt, role_matrix, ownership_cases
from modules.business_logic import Workflow, HypothesisTracker
from modules.vuln_analysis import analyse_security_headers, analyse_information_disclosure, open_redirect_candidates, xss_source_review
from modules.intelligence import readiness, diff_configs, policy_age_days

def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

def main():
    fx = os.path.join(os.path.dirname(__file__), "..", "fixtures")
    js = open(os.path.join(fx, "app.js")).read()
    eps = extract_js_endpoints(js)
    record("js endpoint extraction", "/api/v1/users" in eps, str(eps))
    dd = dedupe_endpoints(["https://A.com/x?b=1", "https://a.com/x?b=2", "https://a.com/y"])
    record("endpoint dedupe", len(dd) == 2, str(len(dd)))
    record("fingerprint cloudflare", "cloudflare" in fingerprint({"CF-Ray": "x"}))
    record("security header report", security_header_report({"X-Frame-Options": "DENY"})["x-frame-options"])
    spec = json.load(open(os.path.join(fx, "openapi.json")))
    inv = parse_openapi(spec)
    record("openapi inventory", len(inv) == 3, str(len(inv)))
    record("auth mechanisms", set(auth_mechanisms(spec)) == {"bearerAuth", "apiKey"})
    record("unauthenticated endpoints", [e["path"] for e in unauthenticated_endpoints(inv)] == ["/public/health"])
    bola = bola_candidates(inv)
    record("bola candidates", len(bola) == 2, str(len(bola)))
    record("excessive data flags", excessive_data_flags({"user": {"password": "x", "name": "n"}}) == ["user.password"])
    tok = "%s.%s.sig" % (b64({"alg": "none", "typ": "JWT"}), b64({"sub": "1"}))
    jwt = analyse_jwt(tok)
    record("jwt alg=none flagged", any("alg=none" in f for f in jwt["flags"]))
    record("jwt bad structure", analyse_jwt("nope")["valid_structure"] is False)
    m = role_matrix(["admin", "user"], ["read", "delete"], {("admin", "read"): True, ("admin", "delete"): True, ("user", "read"): True})
    record("role matrix", m["user"]["delete"] is False and m["admin"]["delete"] is True)
    cases = ownership_cases([{"id": "o1", "owner": "alice"}], ["alice", "bob"])
    record("ownership cases", len(cases) == 1 and cases[0]["actor"] == "bob")
    wf = Workflow("order", ["cart", "paid", "shipped"], [("cart", "paid", "user"), ("paid", "shipped", "admin")])
    record("illegal transitions enumerated", ("cart", "shipped", "user") in wf.illegal_transitions(["user", "admin"]))
    tr = HypothesisTracker(); tr.add("h1", "skip payment", "state model")
    tr.set_status("h1", "TESTING", "trying")
    tr2 = HypothesisTracker.from_json(tr.to_json())
    record("hypothesis tracker round-trip", tr2.items["h1"]["status"] == "TESTING")
    hdrs = json.load(open(os.path.join(fx, "headers.json")))
    obs = analyse_security_headers(hdrs)
    record("cors wildcard+credentials flagged", any(o["check"] == "cors-wildcard-credentials" for o in obs))
    record("disclosure pattern", any(o["check"] == "version-banner" for o in analyse_information_disclosure("Server: Apache/2.4")))
    record("open redirect candidate", len(open_redirect_candidates(["https://x.com/go?next=https://evil.example"])) == 1)
    record("xss sink review", len(xss_source_review(js)) >= 1)
    ok, items = readiness({}, {"policy_verified": True})
    record("readiness incomplete is not ready", ok is False and len(items) == 8)
    record("config diff", diff_configs({"a": 1}, {"a": 2}) == [{"key": "a", "changed": True}])
    record("policy age", policy_age_days("2026-12-01", "2026-12-10") == 9)
    return finish("unit/modules")

if __name__ == "__main__":
    sys.exit(main())
