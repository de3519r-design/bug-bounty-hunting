"""API security research: OpenAPI parsing, endpoint inventory,
authentication-mechanism analysis, response-surface review.

Analysis operates on specifications and on responses the researcher already
holds. This module never calls a live API by itself.
"""
import json, re

MODULE = {"name": "api_research", "version": "1.1.0",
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

# ---------------------------------------------------------------------------
# v1.1.0 additions: detailed parsing, version diff, relationships,
# parameter classification, boundary matrix, mass-assignment review,
# prioritisation and documentation rendering. All analysis stays offline:
# inputs are specs and inventories, never live calls.
# ---------------------------------------------------------------------------

def _resolve_ref(spec, ref):
    """Resolve a local '#/components/...' $ref one step. Anything else
    returns {} — remote refs are never fetched."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return {}
    node = spec
    for part in ref[2:].split("/"):
        if not isinstance(node, dict):
            return {}
        node = node.get(part, {})
    return node if isinstance(node, dict) else {}


def parse_openapi_detailed(spec):
    """Like parse_openapi, but parameters keep location/required/type and
    request bodies expose their top-level property names ($ref resolved
    locally, one level)."""
    if isinstance(spec, str):
        spec = json.loads(spec)
    out = []
    for path, ops in sorted(spec.get("paths", {}).items()):
        for method, op in sorted(ops.items()):
            if not isinstance(op, dict):
                continue
            params = []
            for p in op.get("parameters", []):
                if not isinstance(p, dict):
                    continue
                if "$ref" in p:
                    p = _resolve_ref(spec, p["$ref"]) or p
                schema = p.get("schema") or {}
                params.append({"name": p.get("name"), "in": p.get("in"),
                               "required": bool(p.get("required")),
                               "type": schema.get("type")})
            props = []
            body = op.get("requestBody") or {}
            for media in (body.get("content") or {}).values():
                schema = (media or {}).get("schema") or {}
                if "$ref" in schema:
                    schema = _resolve_ref(spec, schema["$ref"])
                props = sorted((schema.get("properties") or {}).keys())
                if props:
                    break
            out.append({"path": path, "method": method.upper(),
                        "operation_id": op.get("operationId"),
                        "parameters": params,
                        "security": op.get("security", spec.get("security")),
                        "request_body_properties": props})
    return out


def diff_openapi(old, new):
    """Structural diff between two spec versions: endpoints added/removed,
    parameter changes on shared endpoints, security changes (including an
    endpoint becoming unauthenticated) and scheme changes."""
    if isinstance(old, str):
        old = json.loads(old)
    if isinstance(new, str):
        new = json.loads(new)
    key = lambda e: (e["method"], e["path"])
    old_d = {key(e): e for e in parse_openapi_detailed(old)}
    new_d = {key(e): e for e in parse_openapi_detailed(new)}
    param_changes, security_changes = [], []
    for k in sorted(set(old_d) & set(new_d)):
        o, n = old_d[k], new_d[k]
        o_params = {p["name"] for p in o["parameters"]}
        n_params = {p["name"] for p in n["parameters"]}
        if o_params != n_params:
            param_changes.append({"endpoint": "%s %s" % k,
                                  "added": sorted(n_params - o_params),
                                  "removed": sorted(o_params - n_params)})
        if o["security"] != n["security"]:
            security_changes.append({
                "endpoint": "%s %s" % k,
                "from": o["security"], "to": n["security"],
                "became_unauthenticated": n["security"] == []})
    old_schemes, new_schemes = auth_mechanisms(old), auth_mechanisms(new)
    return {
        "added_endpoints": ["%s %s" % k for k in sorted(set(new_d) - set(old_d))],
        "removed_endpoints": ["%s %s" % k for k in sorted(set(old_d) - set(new_d))],
        "parameter_changes": param_changes,
        "security_changes": security_changes,
        "schemes_added": sorted(set(new_schemes) - set(old_schemes)),
        "schemes_removed": sorted(set(old_schemes) - set(new_schemes)),
        "schemes_changed": sorted(
            name for name in set(old_schemes) & set(new_schemes)
            if old_schemes[name] != new_schemes[name]),
    }


def endpoint_relationships(inventory):
    """Group endpoints by resource root and classify collection vs item
    endpoints, so a reviewer sees the shape of the surface at a glance."""
    groups = {}
    for e in inventory:
        segments = [s for s in e["path"].split("/") if s]
        root = segments[0] if segments else ""
        # "item" = the path addresses a specific object (any templated
        # segment), including sub-collections of one object such as
        # /orders/{id}/items. "collection" = no templated segment at all.
        kind = "item" if any(s.startswith("{") for s in segments) else "collection"
        groups.setdefault(root, {"collection": [], "item": []})[kind].append(
            "%s %s" % (e["method"], e["path"]))
    return {root: {k: sorted(v) for k, v in sorted(g.items())}
            for root, g in sorted(groups.items())}


_PARAM_CLASSES = (
    ("object_id", None),  # filled from OBJECT_ID_PARAMS + *_id suffix
    ("pagination", {"page", "limit", "offset", "cursor", "per_page", "size"}),
    ("sorting", {"sort", "order", "order_by", "direction"}),
    ("search", {"q", "query", "search", "keyword"}),
    ("filtering", {"filter", "status", "type", "category", "state"}),
)


def classify_parameters(detailed_inventory):
    """Classify every declared parameter. Returns {endpoint: {class: [names]}}.
    Classification guides review order; it is not a verdict on any parameter."""
    out = {}
    for e in detailed_inventory:
        classes = {}
        for p in e["parameters"]:
            name = p.get("name") or ""
            cls = "other"
            if name in OBJECT_ID_PARAMS or name.endswith("_id"):
                cls = "object_id"
            else:
                for cname, members in _PARAM_CLASSES[1:]:
                    if name in members:
                        cls = cname
                        break
            classes.setdefault(cls, []).append(name)
        out["%s %s" % (e["method"], e["path"])] = classes
    return out


def authorization_boundary_matrix(detailed_inventory):
    """One row per endpoint: is authentication declared, does it carry
    object identifiers (object-level review), is it state-changing
    (function-level review). Review flags, not findings."""
    rows = []
    for e in detailed_inventory:
        obj = [p["name"] for p in e["parameters"]
               if p.get("name") in OBJECT_ID_PARAMS
               or (p.get("name") or "").endswith("_id")]
        obj += [t for t in re.findall(r"\{(\w+)\}", e["path"])
                if t in OBJECT_ID_PARAMS or t.endswith("_id")]
        rows.append({
            "endpoint": "%s %s" % (e["method"], e["path"]),
            "authenticated": e.get("security") != [],
            "object_parameters": sorted(set(obj)),
            "state_changing": e["method"] in ("POST", "PUT", "PATCH", "DELETE"),
            "review": [r for r, on in (
                ("object-level", bool(obj)),
                ("function-level", e["method"] in ("POST", "PUT", "PATCH", "DELETE")),
                ("authentication", e.get("security") == [])) if on],
        })
    return rows


PRIVILEGED_PROPERTIES = ("role", "roles", "is_admin", "admin", "permissions",
                         "permission", "balance", "credit", "verified",
                         "is_verified", "plan", "tier", "owner", "owner_id",
                         "discount", "price_override")


def mass_assignment_candidates(spec):
    """Write endpoints whose request body accepts privilege-shaped
    properties. A candidate means 'check whether the server binds this
    property from the request' — a hypothesis, never a conclusion."""
    out = []
    for e in parse_openapi_detailed(spec):
        if e["method"] not in ("POST", "PUT", "PATCH"):
            continue
        hits = [p for p in e["request_body_properties"]
                if p.lower() in PRIVILEGED_PROPERTIES]
        if hits:
            out.append({"endpoint": "%s %s" % (e["method"], e["path"]),
                        "privileged_properties": hits})
    return out


def prioritize_endpoints(inventory):
    """Rank review order with stated reasons. Scores: object parameters +3,
    explicitly unauthenticated +3, state-changing method +2, request body +1.
    Ranking is triage, not severity."""
    scored = []
    for e in inventory:
        score, reasons = 0, []
        templated = re.findall(r"\{(\w+)\}", e["path"])
        params = list(e.get("parameters") or []) + templated
        if any(p in OBJECT_ID_PARAMS or (p and p.endswith("_id")) for p in params):
            score += 3
            reasons.append("object identifier parameters")
        if e.get("security") == []:
            score += 3
            reasons.append("explicitly unauthenticated")
        if e["method"] in ("POST", "PUT", "PATCH", "DELETE"):
            score += 2
            reasons.append("state-changing method")
        if e.get("has_request_body"):
            score += 1
            reasons.append("request body")
        scored.append({"endpoint": "%s %s" % (e["method"], e["path"]),
                       "score": score, "reasons": reasons})
    return sorted(scored, key=lambda r: (-r["score"], r["endpoint"]))


def render_api_docs(inventory, title="API surface"):
    """Render an inventory as a Markdown document."""
    lines = ["# %s" % title, "",
             "%d endpoint(s)." % len(inventory), ""]
    for e in inventory:
        lines.append("## %s %s" % (e["method"], e["path"]))
        lines.append("")
        if e.get("operation_id"):
            lines.append("- Operation: `%s`" % e["operation_id"])
        params = e.get("parameters") or []
        if params:
            names = [p["name"] if isinstance(p, dict) else p for p in params]
            lines.append("- Parameters: %s" % ", ".join("`%s`" % n for n in names))
        lines.append("- Authentication: %s"
                     % ("none declared" if e.get("security") == []
                        else "declared"))
        lines.append("")
    return "\n".join(lines)
