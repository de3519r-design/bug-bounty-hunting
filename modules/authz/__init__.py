"""Authentication & authorization research support.

Provides: JWT configuration analysis (decode + flag weak configuration —
NO signature cracking, NO bypass), OAuth/OIDC configuration review
checklists, role/permission/object-ownership matrices, and access-control
test-case generation for use with program-issued test accounts only.
"""
import base64, json, time

MODULE = {"name": "authz", "version": "1.1.0",
          "techniques": ["authentication testing"],
          "mode": "active",
          "permission": "Authentication testing is PROHIBITED for some programs (see their config) and requires a GatePass plus program-issued test accounts. Analysis helpers here are offline.",
          "evidence": "Record the role/object matrix and per-case outcomes via modules.evidence."}

def _b64d(segment):
    pad = "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment + pad))

def analyse_jwt(token):
    """Decode a JWT and flag configuration weaknesses. Offline analysis of a
    token the researcher legitimately holds. Never attempts verification
    bypass or key recovery."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"valid_structure": False, "flags": ["not a three-part JWT"]}
    try:
        header, payload = _b64d(parts[0]), _b64d(parts[1])
    except Exception as e:
        return {"valid_structure": False, "flags": ["undecodable: %s" % e]}
    flags = []
    alg = header.get("alg", "")
    if alg.lower() == "none":
        flags.append("CRITICAL: alg=none")
    if alg.upper().startswith("HS") :
        flags.append("symmetric alg (%s): key strength cannot be assessed offline; "
                     "flag for manual review only" % alg)
    if "kid" in header:
        flags.append("kid present: check for injection/path handling in the verifier (manual review)")
    now = int(time.time())
    if "exp" not in payload:
        flags.append("no exp claim: token may not expire")
    elif payload["exp"] - now > 86400 * 30:
        flags.append("exp more than 30 days out: long-lived token")
    if "exp" in payload and payload["exp"] < now:
        flags.append("token is expired")
    sensitive = [k for k in payload if k.lower() in
                 ("password", "secret", "ssn", "credit_card")]
    if sensitive:
        flags.append("sensitive data in payload claims: %s" % ", ".join(sensitive))
    return {"valid_structure": True, "header": header, "flags": flags,
            "claims": sorted(payload.keys())}

def role_matrix(roles, actions, grants):
    """Build a role x action matrix from a grants dict {(role, action): bool}."""
    matrix = {r: {a: bool(grants.get((r, a), False)) for a in actions} for r in roles}
    return matrix

def ownership_cases(objects, accounts):
    """Generate cross-account access test cases: for each object owned by
    account A, a case asking whether account B can read/modify it. Cases are
    executed ONLY with program-issued test accounts and canary objects."""
    cases = []
    for obj in objects:
        for acct in accounts:
            if acct != obj["owner"]:
                cases.append({"object": obj["id"], "owner": obj["owner"],
                              "actor": acct, "expected": "DENIED",
                              "check": "read+modify attempt must fail and be logged"})
    return cases

def privilege_diff(matrix, low_role, high_role):
    """Actions a low role can perform that look like high-role territory is
    NOT inferable from names; this returns the exact grant difference so a
    human can judge it."""
    return {"only_low": sorted(a for a, v in matrix.get(low_role, {}).items()
                               if v and not matrix.get(high_role, {}).get(a)),
            "only_high": sorted(a for a, v in matrix.get(high_role, {}).items()
                                if v and not matrix.get(low_role, {}).get(a))}

OAUTH_REVIEW = [
    "redirect_uri uses exact-match allowlist (no wildcards/prefix match)",
    "state parameter present, unguessable, and verified on callback",
    "PKCE required for public clients (code_challenge_method=S256)",
    "authorization codes are single-use and short-lived",
    "refresh tokens rotate and are bound to the client",
    "scope escalation on refresh is rejected",
    "tokens are not leaked via Referer, logs, or fragment handling",
]
RESET_REVIEW = [
    "reset token is single-use, expires quickly, and is bound to the account",
    "requesting a reset does not reveal whether the account exists",
    "reset invalidates other sessions/tokens (or the gap is a documented finding)",
    "host-header / parameter injection cannot poison the reset link",
    "rate limiting exists on reset requests (verified within program limits)",
]

# ---------------------------------------------------------------------------
# v1.1.0 additions: structured test-case generation for REST surfaces,
# tenant isolation, session-state review and ownership transitions.
# Every case is a task for program-issued test accounts and canary objects.
# ---------------------------------------------------------------------------

CANARY_RULE = ("Use only canary objects created by the test accounts "
               "themselves. Stop immediately if any response contains data "
               "that belongs to a real third party.")

_IDOR_WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def idor_test_cases(inventory, accounts=("alice", "bob")):
    """Cross-account cases for inventory endpoints carrying object
    identifiers. GET endpoints get a read case; write methods get a modify
    case. `inventory` entries follow modules.api_research.parse_openapi."""
    import re as _re
    cases = []
    a, b = (list(accounts) + ["alice", "bob"])[:2]
    for e in inventory:
        params = list(e.get("parameters") or [])
        params += _re.findall(r"\{(\w+)\}", e.get("path", ""))
        obj = [p for p in params
               if p and (p.endswith("_id") or p in
                         ("id", "userId", "user_id", "uuid"))]
        if not obj:
            continue
        kind = "modify" if e["method"] in _IDOR_WRITE_METHODS else "read"
        cases.append({"endpoint": "%s %s" % (e["method"], e["path"]),
                      "case": "cross-account-%s" % kind,
                      "actor": b, "object_owner": a,
                      "object_parameters": sorted(set(obj)),
                      "expected": "DENIED",
                      "data": "canary-only", "stop_rule": CANARY_RULE})
    return cases


_ADMIN_SEGMENTS = ("admin", "manage", "internal", "moderate", "staff")


def bfla_cases(inventory, low_role="member"):
    """Function-level cases: state-changing or admin-shaped endpoints a
    low-privilege role should not be able to invoke."""
    cases = []
    for e in inventory:
        segments = [s for s in e["path"].split("/") if s]
        admin_shaped = any(s in _ADMIN_SEGMENTS for s in segments)
        if e["method"] in _IDOR_WRITE_METHODS and (admin_shaped or e["method"] == "DELETE"):
            cases.append({"endpoint": "%s %s" % (e["method"], e["path"]),
                          "case": "low-privilege-function-access",
                          "actor_role": low_role,
                          "expected": "DENIED",
                          "basis": "admin-shaped path" if admin_shaped
                                   else "destructive method",
                          "data": "canary-only", "stop_rule": CANARY_RULE})
    return cases


def tenant_isolation_cases(objects):
    """objects: [{id, tenant}]. One case per object asking whether an
    account from a DIFFERENT tenant can reach it."""
    tenants = sorted({o["tenant"] for o in objects})
    cases = []
    for obj in objects:
        for t in tenants:
            if t != obj["tenant"]:
                cases.append({"object": obj["id"], "object_tenant": obj["tenant"],
                              "actor_tenant": t, "expected": "DENIED",
                              "case": "cross-tenant-access",
                              "data": "canary-only", "stop_rule": CANARY_RULE})
    return cases


def session_state_review(sessions):
    """Review session metadata the researcher legitimately holds (their own
    test accounts). Records: {label, created, last_seen, expires,
    ip_changes, ua_changes, survives_password_change}. Timestamps are epoch
    seconds. Returns review notes, never session material."""
    notes = []
    for s in sessions:
        label = s.get("label", "?")
        if s.get("survives_password_change"):
            notes.append({"session": label, "check": "survives-password-change",
                          "detail": "session stayed valid after a password "
                                    "change; confirm this is intended"})
        if "expires" not in s or s.get("expires") is None:
            notes.append({"session": label, "check": "no-expiry-recorded",
                          "detail": "no expiry on record for this session"})
        elif s.get("created") is not None and \
                s["expires"] - s["created"] > 86400 * 30:
            notes.append({"session": label, "check": "long-lived-session",
                          "detail": "lifetime over 30 days"})
        if (s.get("ip_changes") or 0) > 3:
            notes.append({"session": label, "check": "many-ip-changes",
                          "detail": "%d IP changes in one session"
                                    % s["ip_changes"]})
        if (s.get("ua_changes") or 0) > 2:
            notes.append({"session": label, "check": "many-ua-changes",
                          "detail": "%d user-agent changes in one session"
                                    % s["ua_changes"]})
    return notes


def ownership_transition_cases(transfers):
    """transfers: [{object, from_owner, to_owner, consent_recorded}].
    Generates the two checks every transfer needs — consent on record and
    the previous owner losing access — plus a note when consent is absent."""
    cases, notes = [], []
    for t in transfers:
        cases.append({"object": t["object"], "case": "previous-owner-access",
                      "actor": t["from_owner"], "expected": "DENIED",
                      "detail": "after transfer to %s, the previous owner "
                                "must lose read and modify access"
                                % t["to_owner"],
                      "data": "canary-only", "stop_rule": CANARY_RULE})
        if not t.get("consent_recorded"):
            notes.append({"object": t["object"],
                          "check": "transfer-without-recorded-consent",
                          "detail": "no consent step on record for transfer "
                                    "from %s to %s"
                                    % (t["from_owner"], t["to_owner"])})
    return {"cases": cases, "notes": notes}
