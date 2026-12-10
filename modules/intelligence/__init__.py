"""Program intelligence: readiness checklists and policy-change tracking
over per-program config files. Configs live OUTSIDE this repo in real use
(~/workspace/bugbounty/programs/); the repo ships templates only.
"""
import hashlib, json, os

MODULE = {"name": "intelligence", "version": "1.0.0",
          "techniques": ["passive research"], "mode": "local",
          "permission": "Local config analysis.",
          "evidence": "Readiness output is stored with the program's research plan."}

READINESS = [
    ("policy_verified", "Official policy read from the program's own page"),
    ("scope_mapped", "Scope roots/patterns recorded from the official policy"),
    ("exclusions_recorded", "Excluded hosts file exists and is wired into the config"),
    ("rate_cap_known", "Numeric per-host rate cap known (else requesting stages fail closed)"),
    ("identifier_known", "Required User-Agent / header identifier recorded"),
    ("automation_allowed", "Program permits the intended automation class"),
    ("test_accounts_ready", "Program-issued test accounts available (for auth testing)"),
    ("payout_compatible", "Payout route compatible with the researcher's constraints"),
]

def readiness(cfg, facts):
    """facts: dict of booleans gathered by the researcher. Returns
    (ready: bool, checklist with per-item status)."""
    items = []
    for key, label in READINESS:
        items.append({"key": key, "label": label, "ok": bool(facts.get(key))})
    return all(i["ok"] for i in items), items

def config_fingerprint(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()

def diff_configs(old, new):
    """Key-level diff between two program config dicts (policy/scope change
    tracking). Values are compared, never printed wholesale by callers."""
    diffs = []
    for key in sorted(set(old) | set(new)):
        if old.get(key) != new.get(key):
            diffs.append({"key": key, "changed": True})
    return diffs

def policy_age_days(verified_at_iso, now_iso):
    from datetime import date
    a = date.fromisoformat(verified_at_iso)
    b = date.fromisoformat(now_iso)
    return (b - a).days
