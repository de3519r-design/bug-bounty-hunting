"""API security research: OpenAPI parsing, endpoint inventory,
authentication-mechanism analysis, response-surface review.

Analysis operates on specifications and on responses the researcher already
holds. This module never calls a live API by itself.
"""
import json, re

MODULE = {"name": "api_research", "version": "1.0.0",
          "techniques": ["HTTP requests", "passive research"],
          "mode": "active",
          "permission": "Reviewing a spec is passive; exercising endpoints requires a GatePass.",
          "evidence": "Keep the spec/response fixtures with the finding via modules.evidence."}

def parse_openapi(spec):
    """Accept an OpenAPI/Swagger dict (or JSON string) -> endpoint inventory."""
    if isinstance(spec, str):
        spec = json.loads(spec)
    paths = spec.get("paths", {})
    inventory = []
    for path, ops in sorted(paths.items()):
        for method, op in sorted(ops.items()):
            if not isinstance(op, dict):
                continue
            params = [p.get("name") for p in op.get("parameters", []) if isinstance(p, dict)]
            inventory.append({"path": path, "method": method.upper(),
                              "operation_id": op.get("operationId"),
                              "parameters": params,
                              "security": op.get("security", spec.get("security")),
                              "has_request_body": "requestBody" in op})
    return inventory

def auth_mechanisms(spec):
    """Summarise declared security schemes of an OpenAPI document."""
    if isinstance(spec, str):
        spec = json.loads(spec)
    schemes = (spec.get("components", {}).get("securitySchemes")
               or spec.get("securityDefinitions") or {})
    out = {}
    for name, s in schemes.items():
        out[name] = {"type": s.get("type"), "scheme": s.get("scheme"),
                     "in": s.get("in"), "name": s.get("name")}
    return out

def unauthenticated_endpoints(inventory):
    """Endpoints whose effective security is explicitly empty ([])."""
    return [e for e in inventory if e.get("security") == []]

OBJECT_ID_PARAMS = ("id", "user_id", "userId", "account_id", "accountId",
                    "tenant_id", "tenantId", "order_id", "orderId", "uuid")

def bola_candidates(inventory):
    """Endpoints carrying object-identifier parameters — BOLA/IDOR review
    candidates. Candidates are review tasks, NOT findings."""
    out = []
    for e in inventory:
        hits = [p for p in e.get("parameters", [])
                if p in OBJECT_ID_PARAMS or (p and p.endswith("_id"))]
        templated = re.findall(r"\{(\w+)\}", e["path"])
        hits += [t for t in templated if t in OBJECT_ID_PARAMS or t.endswith("_id")]
        if hits:
            out.append({**e, "object_params": sorted(set(hits))})
    return out

SENSITIVE_KEYS = ("password", "passwd", "secret", "token", "ssn", "credit_card",
                  "card_number", "private_key", "api_key")

def excessive_data_flags(response_obj, allowed_keys=None):
    """Flag sensitive keys present in a response object the researcher holds.
    Returns the offending key paths; values are never returned."""
    flags = []
    def walk(obj, path):
        if isinstance(obj, dict):
            for k, v in obj.items():
                p = "%s.%s" % (path, k) if path else k
                if k.lower() in SENSITIVE_KEYS and (allowed_keys is None or k not in allowed_keys):
                    flags.append(p)
                walk(v, p)
        elif isinstance(obj, list):
            for i, v in enumerate(obj[:5]):
                walk(v, "%s[%d]" % (path, i))
    walk(response_obj, "")
    return flags

def graphql_endpoint_hint(urls):
    return [u for u in urls if "/graphql" in u or "graphql" in u.rsplit("/", 1)[-1]]
