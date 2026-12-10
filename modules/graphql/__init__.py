"""GraphQL security research: introspection parsing, schema inventory,
query structure analysis, sensitive-field identification and authorization
test-case generation.

Everything here analyses artefacts the researcher already holds (an
introspection response, a schema, a query document, an error payload).
This module never calls a live GraphQL endpoint by itself; exercising any
generated test case against a real API requires a GatePass for that program.

Query analysis uses a small hand-written lexer/parser for the selection-set
grammar. It is not a full GraphQL implementation: it does not validate
against a schema, does not evaluate variables or directive semantics, and
estimates complexity with the documented model below.
"""
import json
import re

MODULE = {"name": "graphql", "version": "1.0.0",
          "techniques": ["passive research", "HTTP requests"],
          "mode": "active",
          "permission": "Parsing introspection/schema/query artefacts is passive; "
                        "sending any query to a live endpoint requires a GatePass.",
          "evidence": "Keep the introspection response and query documents with "
                      "the finding via modules.evidence."}

# --------------------------------------------------------------------------
# Introspection parsing
# --------------------------------------------------------------------------

def type_ref_str(ref):
    """Render an introspection TypeRef the way a schema prints it:
    NON_NULL(LIST(User)) -> '[User]!'."""
    if not isinstance(ref, dict):
        return "?"
    kind = ref.get("kind")
    if kind == "NON_NULL":
        return type_ref_str(ref.get("ofType")) + "!"
    if kind == "LIST":
        return "[" + type_ref_str(ref.get("ofType")) + "]"
    return ref.get("name") or "?"


def named_type(ref):
    """Unwrap NON_NULL/LIST down to the named type."""
    while isinstance(ref, dict) and ref.get("kind") in ("NON_NULL", "LIST"):
        ref = ref.get("ofType")
    return ref.get("name") if isinstance(ref, dict) else None


def parse_introspection(data):
    """Accept a full introspection response (dict or JSON string, with or
    without the outer data/__schema wrapper) -> normalised schema dict."""
    if isinstance(data, str):
        data = json.loads(data)
    if isinstance(data, dict) and "data" in data:
        data = data["data"]
    if isinstance(data, dict) and "__schema" in data:
        data = data["__schema"]
    types = {}
    for t in data.get("types", []):
        if not isinstance(t, dict) or not t.get("name"):
            continue
        fields = {}
        for f in t.get("fields") or []:
            fields[f["name"]] = {
                "type": type_ref_str(f.get("type")),
                "named_type": named_type(f.get("type")),
                "args": {a["name"]: type_ref_str(a.get("type"))
                         for a in f.get("args") or []},
                "deprecated": bool(f.get("isDeprecated")),
                "deprecation_reason": f.get("deprecationReason"),
            }
        types[t["name"]] = {
            "kind": t.get("kind"),
            "fields": fields,
            "input_fields": {f["name"]: type_ref_str(f.get("type"))
                             for f in t.get("inputFields") or []},
            "enum_values": [e["name"] for e in t.get("enumValues") or []],
            "interfaces": [i.get("name") for i in t.get("interfaces") or []],
        }
    def _name(key):
        node = data.get(key)
        return node.get("name") if isinstance(node, dict) else None
    return {"query_type": _name("queryType"),
            "mutation_type": _name("mutationType"),
            "subscription_type": _name("subscriptionType"),
            "types": types}


def operation_inventory(schema):
    """Every root operation field: queries, mutations, subscriptions."""
    out = []
    for op, key in (("query", "query_type"), ("mutation", "mutation_type"),
                    ("subscription", "subscription_type")):
        root = schema.get(key)
        if not root or root not in schema["types"]:
            continue
        for fname, f in sorted(schema["types"][root]["fields"].items()):
            out.append({"operation": op, "field": fname,
                        "args": f["args"], "return_type": f["type"],
                        "return_named_type": f["named_type"],
                        "returns_object": schema["types"].get(
                            f["named_type"], {}).get("kind") in
                            ("OBJECT", "INTERFACE", "UNION"),
                        "deprecated": f["deprecated"]})
    return out


SENSITIVE_FIELD_PATTERNS = ("password", "passwd", "secret", "token", "ssn",
                            "credit_card", "card_number", "private_key",
                            "api_key", "apikey", "session_id", "auth_code",
                            "recovery_code", "otp")

def sensitive_fields(schema):
    """Object/interface fields whose names look credential- or PII-bearing.
    A name match is a review lead, not a finding: exposure still depends on
    who can reach the field, which is what the test cases are for."""
    out = []
    for tname, t in sorted(schema["types"].items()):
        if t["kind"] not in ("OBJECT", "INTERFACE"):
            continue
        if tname.startswith("__"):
            continue
        for fname in sorted(t["fields"]):
            low = fname.lower()
            hit = next((p for p in SENSITIVE_FIELD_PATTERNS if p in low), None)
            if hit:
                out.append({"type": tname, "field": fname,
                            "matched": hit,
                            "return_type": t["fields"][fname]["type"]})
    return out


def introspection_analysis(schema, introspection_reachable):
    """Configuration review notes for a GraphQL surface. Every note is a
    review item with a stated basis; none of them is a vulnerability."""
    notes = []
    if introspection_reachable:
        notes.append({"check": "introspection-enabled",
                      "severity_hint": "review",
                      "detail": "Introspection answered. Acceptable for public "
                                "APIs by design in many programs; confirm the "
                                "program treats schema disclosure as in scope "
                                "before reporting it as anything."})
    sens = sensitive_fields(schema)
    if sens:
        notes.append({"check": "sensitive-fields-in-schema",
                      "severity_hint": "review",
                      "detail": "%d field(s) with credential/PII-like names: %s"
                                % (len(sens), ", ".join(
                                    "%s.%s" % (s["type"], s["field"])
                                    for s in sens[:8]))})
    deprecated = [(op["operation"], op["field"])
                  for op in operation_inventory(schema) if op["deprecated"]]
    if deprecated:
        notes.append({"check": "deprecated-operations",
                      "severity_hint": "review",
                      "detail": "Deprecated root fields still served: %s"
                                % ", ".join("%s.%s" % d for d in deprecated)})
    muts = [op for op in operation_inventory(schema)
            if op["operation"] == "mutation"]
    if muts:
        notes.append({"check": "mutation-surface",
                      "severity_hint": "review",
                      "detail": "%d mutation(s) exposed; each one needs an "
                                "authorization review (see test cases)."
                                % len(muts)})
    return notes


# --------------------------------------------------------------------------
# Query document analysis
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"""
    (?P<comment>\#[^\n]*)
  | (?P<name>[_A-Za-z][_0-9A-Za-z]*)
  | (?P<float>-?\d+\.\d+(?:[eE][+-]?\d+)?)
  | (?P<int>-?\d+)
  | (?P<string>"(?:\\.|[^"\\])*"|\"\"\"(?:\\.|[^"\\])*\"\"\")
  | (?P<spread>\.\.\.)
  | (?P<punct>[!$&():=@\[\]{}|])
  | (?P<ws>\s+)
""", re.VERBOSE)


class _Tok:
    __slots__ = ("kind", "value")

    def __init__(self, kind, value):
        self.kind, self.value = kind, value

    def __repr__(self):
        return "<%s %s>" % (self.kind, self.value)


def _lex(doc):
    toks, pos = [], 0
    while pos < len(doc):
        m = _TOKEN_RE.match(doc, pos)
        if not m:
            raise ValueError("cannot tokenise at offset %d: %r"
                             % (pos, doc[pos:pos + 12]))
        pos = m.end()
        kind = m.lastgroup
        if kind in ("ws", "comment"):
            continue
        toks.append(_Tok(kind, m.group()))
    toks.append(_Tok("eof", ""))
    return toks


class _Parser:
    def __init__(self, toks):
        self.toks, self.i = toks, 0
        self.fragments = {}

    def peek(self):
        return self.toks[self.i]

    def next(self):
        tok = self.toks[self.i]
        self.i += 1
        return tok

    def expect(self, value):
        tok = self.next()
        if tok.value != value:
            raise ValueError("expected %r, found %r" % (value, tok.value))

    def skip_parens(self):
        """Skip a balanced (...) group (arguments / variable definitions)."""
        if self.peek().value != "(":
            return
        depth = 0
        while True:
            tok = self.next()
            if tok.kind == "eof":
                raise ValueError("unbalanced parentheses")
            if tok.value == "(":
                depth += 1
            elif tok.value == ")":
                depth -= 1
                if depth == 0:
                    return

    def skip_directives(self):
        while self.peek().value == "@":
            self.next()
            self.next()  # directive name
            self.skip_parens()

    def parse_document(self):
        operations = []
        while self.peek().kind != "eof":
            tok = self.peek()
            if tok.value == "{":
                operations.append(self.parse_operation("query", None))
            elif tok.value in ("query", "mutation", "subscription"):
                self.next()
                name = None
                if self.peek().kind == "name":
                    name = self.next().value
                self.skip_parens()
                self.skip_directives()
                operations.append(self.parse_operation(tok.value, name))
            elif tok.value == "fragment":
                self.next()
                fname = self.next().value
                self.expect("on")
                self.next()  # type condition
                self.skip_directives()
                self.fragments[fname] = self.parse_selection_set()
            else:
                raise ValueError("unexpected token %r" % tok.value)
        return operations

    def parse_operation(self, optype, name):
        selections = self.parse_selection_set()
        return {"type": optype, "name": name, "selections": selections}

    def parse_selection_set(self):
        self.expect("{")
        selections = []
        while self.peek().value != "}":
            if self.peek().kind == "eof":
                raise ValueError("unterminated selection set")
            selections.append(self.parse_selection())
        self.next()  # }
        return selections

    def parse_selection(self):
        tok = self.peek()
        if tok.value == "...":
            self.next()
            if self.peek().value == "on":
                self.next()
                self.next()  # type name
                self.skip_directives()
                return {"kind": "inline",
                        "selections": self.parse_selection_set()}
            name = self.next().value
            self.skip_directives()
            return {"kind": "spread", "name": name}
        first = self.next()
        if first.kind != "name":
            raise ValueError("expected field name, found %r" % first.value)
        alias, field = None, first.value
        if self.peek().value == ":":
            self.next()
            alias, field = field, self.next().value
        self.skip_parens()
        self.skip_directives()
        selections = []
        if self.peek().value == "{":
            selections = self.parse_selection_set()
        return {"kind": "field", "name": field, "alias": alias,
                "selections": selections}


def _measure(selections, fragments, depth, guard):
    """Return (field_count, max_depth, complexity) for a selection list.

    Complexity model (documented, deliberately simple): every field node
    costs 1 + the cost of its children; a fragment spread costs the cost of
    the fragment body. No per-field weights, no list multipliers.
    """
    fields = complexity = 0
    max_depth = depth - 1
    for sel in selections:
        if sel["kind"] == "field":
            f, d, c = _measure(sel["selections"], fragments, depth + 1, guard)
            fields += 1 + f
            complexity += 1 + c
            max_depth = max(max_depth, d if sel["selections"] else depth)
        elif sel["kind"] == "inline":
            f, d, c = _measure(sel["selections"], fragments, depth, guard)
            fields += f
            complexity += c
            max_depth = max(max_depth, d)
        elif sel["kind"] == "spread":
            if sel["name"] in guard:
                continue  # fragment cycle: count once, never loop
            body = fragments.get(sel["name"])
            if body is None:
                continue
            f, d, c = _measure(body, fragments, depth,
                               guard | {sel["name"]})
            fields += f
            complexity += c
            max_depth = max(max_depth, d)
    return fields, max_depth, complexity


def analyze_query(doc):
    """Analyse one GraphQL document string: operations with depth, field
    counts and complexity under the documented model."""
    parser = _Parser(_lex(doc))
    operations = parser.parse_document()
    out = []
    for op in operations:
        fields, depth, complexity = _measure(
            op["selections"], parser.fragments, 1, frozenset())
        out.append({"type": op["type"], "name": op["name"],
                    "depth": depth, "fields": fields,
                    "complexity": complexity,
                    "fragments_used": sorted(parser.fragments)})
    return {"operations": out,
            "max_depth": max((o["depth"] for o in out), default=0),
            "total_fields": sum(o["fields"] for o in out),
            "total_complexity": sum(o["complexity"] for o in out)}


def depth_assessment(analysis, depth_limit=None, complexity_limit=None):
    """Compare an analyze_query result against stated limits. With no limits
    given it reports measurements only — it never invents a policy."""
    notes = []
    if depth_limit is not None and analysis["max_depth"] > depth_limit:
        notes.append({"check": "depth-over-limit",
                      "detail": "max depth %d exceeds stated limit %d"
                                % (analysis["max_depth"], depth_limit)})
    if complexity_limit is not None and \
            analysis["total_complexity"] > complexity_limit:
        notes.append({"check": "complexity-over-limit",
                      "detail": "complexity %d exceeds stated limit %d"
                                % (analysis["total_complexity"],
                                   complexity_limit)})
    return notes


# --------------------------------------------------------------------------
# Error responses and test-case generation
# --------------------------------------------------------------------------

_ERROR_PATTERNS = (
    ("stacktrace-in-errors", re.compile(r"stacktrace|stack_trace", re.I),
     "Error payload carries a stack trace reference."),
    ("internal-path-in-errors", re.compile(r"(/[\w.-]+){2,}\.(py|js|ts|rb|go|java)\b"),
     "Error message exposes an internal source path."),
    ("sql-in-errors", re.compile(r"\b(SELECT|INSERT INTO|UPDATE\s+\w+\s+SET|syntax error.*sql)\b", re.I),
     "Error message leaks SQL detail."),
    ("debug-extensions", re.compile(r"\"debug\"|\"exception\""),
     "Error extensions carry debug/exception blocks."),
)


def analyze_error_response(payload):
    """Review a GraphQL error payload the researcher already holds.
    Returns review notes; raw messages are never echoed back."""
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            payload = {"raw": payload}
    text = json.dumps(payload) if not isinstance(payload, str) else payload
    notes = []
    for check, pattern, detail in _ERROR_PATTERNS:
        if pattern.search(text):
            notes.append({"check": check, "detail": detail})
    errors = payload.get("errors") if isinstance(payload, dict) else None
    if isinstance(errors, list):
        for err in errors:
            code = (err.get("extensions") or {}).get("code")
            if code:
                notes.append({"check": "error-code",
                              "detail": "extensions.code=%s" % code})
    return notes


_ID_ARG = re.compile(r"(^id$|_id$|Id$|uuid)", re.I)


def authorization_test_cases(schema, actors=("alice", "bob")):
    """Generate authorization review cases for every root operation.

    Cases are tasks for a human or gated agent to run against the program's
    own test accounts — never findings. Object-returning operations with an
    identifier argument get a cross-account case; every operation gets an
    unauthenticated case; mutations additionally get a low-privilege case.
    """
    cases = []
    a, b = (list(actors) + ["alice", "bob"])[:2]
    for op in operation_inventory(schema):
        base = {"operation": op["operation"], "field": op["field"],
                "return_type": op["return_type"]}
        cases.append({**base, "case": "unauthenticated-access",
                      "actor": None,
                      "expectation": "rejected or public-only data; anything "
                                     "else is a review finding"})
        id_args = [arg for arg in op["args"] if _ID_ARG.search(arg)]
        if id_args and op["returns_object"]:
            cases.append({**base, "case": "cross-account-object-access",
                          "actor": b, "object_owner": a,
                          "id_arguments": id_args,
                          "expectation": "actor must not read or affect the "
                                         "other account's object (BOLA/IDOR "
                                         "review)"})
        if op["operation"] == "mutation":
            cases.append({**base, "case": "low-privilege-mutation",
                          "actor": b,
                          "expectation": "mutation denied for an actor "
                                         "without the required role (BFLA "
                                         "review)"})
    return cases
