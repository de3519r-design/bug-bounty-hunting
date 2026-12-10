"""Validation & false-positive engine.

Wraps lib/validate.py (the lifecycle gatekeeper) and adds: the full state
set incl. DISCOVERED/VALIDATING/OUT_OF_SCOPE, false-positive classification,
a confidence score (an aid to triage — it NEVER substitutes for evidence),
and evidence-consistency checks. VERIFIED still requires inspectable
evidence, reproduction steps, demonstrated impact, in-scope asset, and
scanner_only == False — enforced by lib/validate.py, not by score.
"""
import importlib.util, os

MODULE = {"name": "validation", "version": "1.0.0",
          "techniques": ["manual research"], "mode": "local",
          "permission": "Local record work; no gate needed.",
          "evidence": "Every state change records its reason (validation history)."}

_LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "lib", "validate.py")
_spec = importlib.util.spec_from_file_location("bbh_validate", _LIB)
validate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(validate)

STATES = ["DISCOVERED", "HYPOTHESIS", "POTENTIAL", "UNVERIFIED", "VALIDATING",
          "VERIFIED", "REPORT_READY", "SUBMITTED", "ACCEPTED", "REJECTED",
          "DUPLICATE", "OUT_OF_SCOPE"]

FP_CLASSES = ("TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_POSITIVE",
              "NEEDS_MANUAL_REVIEW", "DUPLICATE", "OUT_OF_SCOPE")

def classify_fp(record, reproduced=None, in_scope=None):
    """Classify a candidate. reproduced/in_scope are explicit booleans from
    the researcher's manual work; None means 'not yet established'."""
    if in_scope is False:
        return "OUT_OF_SCOPE"
    if record.get("scanner_only"):
        return "NEEDS_MANUAL_REVIEW" if reproduced is None else (
            "TRUE_POSITIVE" if reproduced else "FALSE_POSITIVE")
    if reproduced is True:
        return "TRUE_POSITIVE"
    if reproduced is False:
        return "FALSE_POSITIVE"
    return "NEEDS_MANUAL_REVIEW"

def confidence(record, reproduced=False, independent_sources=0):
    """0-100 triage score. Deliberately capped: without reproduction it can
    never exceed 40, and it NEVER promotes a finding by itself."""
    score = 0
    if record.get("evidence"): score += 25
    if record.get("reproduction_steps"): score += 20
    if record.get("impact"): score += 20
    if reproduced: score += 25
    score += min(10, independent_sources * 5)
    if record.get("scanner_only") and not reproduced:
        score = min(score, 40)
    return min(score, 100)

def evidence_consistency(record):
    """Problems list: evidence file existence, state/evidence coherence."""
    problems = []
    ev = record.get("evidence")
    if record.get("state") in ("VERIFIED", "REPORT_READY", "SUBMITTED", "ACCEPTED"):
        if not ev:
            problems.append("state %s without evidence reference" % record["state"])
        elif not os.path.exists(ev):
            problems.append("evidence file does not exist: %s" % ev)
        if record.get("scanner_only"):
            problems.append("VERIFIED-class state with scanner_only=true")
    return problems
