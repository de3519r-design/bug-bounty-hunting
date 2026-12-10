"""Scope matching: is a host inside a program's scope, and not excluded?

Rules (mirroring the P0 gate in hunt.sh):
  * a host matches if it equals a scope root, is a subdomain of a root, or
    matches a scope pattern like "*.example.com";
  * an excluded host NEVER matches, even if a wildcard covers it textually
    (wildcard-matched is not the same as testing-authorised);
  * anything unclear returns False (default deny).
"""
import fnmatch, os

def _norm(host):
    host = (host or "").strip().lower()
    for prefix in ("https://", "http://"):
        if host.startswith(prefix):
            host = host[len(prefix):]
    return host.split("/")[0].split(":")[0].rstrip(".")

def load_exclusions(program_cfg, base_dir=None):
    path = program_cfg.get("excluded_hosts_file")
    if not path:
        return set()
    if base_dir and not os.path.isabs(path):
        path = os.path.join(base_dir, path)
    if not os.path.exists(path):
        return set()
    with open(path, encoding="utf-8") as fh:
        return {_norm(l) for l in fh if l.strip() and not l.startswith("#")}

INTERNAL_MARKERS = (".corp.", ".internal.", ".intranet.")

def is_internal_looking(host):
    h = _norm(host)
    return any(m in "." + h for m in INTERNAL_MARKERS) or \
        h.startswith(("intranet.", "internal."))

def host_in_scope(host, program_cfg, exclusions=None):
    h = _norm(host)
    if not h:
        return False
    excl = exclusions if exclusions is not None else load_exclusions(program_cfg)
    if h in excl:
        return False
    if is_internal_looking(h):
        # Internal-looking hosts are NEVER authorised by a wildcard match
        # alone (P0 host-audit decision, 2026-12-10). They pass only when
        # the host itself is named exactly in scope_roots.
        return h in {_norm(r) for r in program_cfg.get("scope_roots", [])}
    for root in program_cfg.get("scope_roots", []):
        r = _norm(root)
        if h == r or h.endswith("." + r):
            return True
    for pat in program_cfg.get("scope_patterns", []):
        if fnmatch.fnmatch(h, _norm(pat)):
            return True
    return False

def filter_scope(hosts, program_cfg, exclusions=None):
    """Split hosts into (in_scope, out_of_scope) preserving order."""
    inside, outside = [], []
    for h in hosts:
        (inside if host_in_scope(h, program_cfg, exclusions) else outside).append(h)
    return inside, outside
