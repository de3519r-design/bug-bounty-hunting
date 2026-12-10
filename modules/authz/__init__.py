"""Authentication & authorization research support.

Provides: JWT configuration analysis (decode + flag weak configuration —
NO signature cracking, NO bypass), OAuth/OIDC configuration review
checklists, role/permission/object-ownership matrices, and access-control
test-case generation for use with program-issued test accounts only.
"""
import base64, json, time

MODULE = {"name": "authz", "version": "1.0.0",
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
