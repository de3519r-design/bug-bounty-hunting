#!/usr/bin/env python3
"""validate.py — finding validation engine for the bug-bounty-hunting kit.

A finding is a JSON record. This tool is the gatekeeper for its lifecycle:

    HYPOTHESIS -> POTENTIAL -> UNVERIFIED -> VERIFIED -> REPORT_READY
    -> SUBMITTED -> ACCEPTED / REJECTED / DUPLICATE

The VERIFIED transition is refused unless the record carries all of:
  * evidence        — a path to a file that actually exists on disk
  * reproduction_steps — a non-empty list (or non-empty string)
  * impact          — a demonstrated security impact statement
  * scope_ref       — a reference tying the asset to the program scope
  * scanner_only    — must be exactly false (scanner output alone is a lead)

Deduplication is by sha256(program | asset | title), normalised.

Commands:
  check     <finding.json>                 structural validation of one record
  transition <finding.json> <NEW_STATE>    enforce gates, rewrite state in place
  add       <registry.json> <finding.json> append to a registry, refusing dupes
  list      <registry.json>                print registry contents

Exit codes: 0 = ok, 2 = refused by a gate, 1 = usage / IO error.
No network access. Standard library only.
"""

import hashlib
import json
import os
import sys

STATES = [
    "HYPOTHESIS", "POTENTIAL", "UNVERIFIED", "VERIFIED", "REPORT_READY",
    "SUBMITTED", "ACCEPTED", "REJECTED", "DUPLICATE",
]

REQUIRED_FIELDS = ["program", "asset", "title", "classification", "state"]


def load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def finding_hash(rec):
    key = "|".join(
        str(rec.get(f, "")).strip().lower()
        for f in ("program", "asset", "title")
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def structural_errors(rec):
    errs = []
    if not isinstance(rec, dict):
        return ["record is not a JSON object"]
    for field in REQUIRED_FIELDS:
        if not rec.get(field):
            errs.append("missing required field: %s" % field)
    if rec.get("state") and rec["state"] not in STATES:
        errs.append("unknown state: %s" % rec["state"])
    return errs


def verified_gate_errors(rec):
    """Everything that must hold before a finding may be called VERIFIED."""
    errs = []
    ev = rec.get("evidence")
    if not ev:
        errs.append("VERIFIED refused: no evidence reference")
    elif not os.path.isfile(ev):
        errs.append("VERIFIED refused: evidence file does not exist: %s" % ev)
    steps = rec.get("reproduction_steps")
    if not steps or (isinstance(steps, (list, str)) and len(steps) == 0):
        errs.append("VERIFIED refused: reproduction_steps is empty")
    if not rec.get("impact"):
        errs.append("VERIFIED refused: no demonstrated impact recorded")
    if not rec.get("scope_ref"):
        errs.append("VERIFIED refused: no scope reference recorded")
    if rec.get("scanner_only") is not False:
        errs.append(
            "VERIFIED refused: scanner_only is not false — scanner output "
            "alone is a lead, not a finding"
        )
    return errs


def cmd_check(path):
    rec = load_json(path)
    errs = structural_errors(rec)
    if errs:
        for e in errs:
            print("INVALID: %s" % e)
        return 2
    print("OK: structurally valid finding (%s, state=%s)" % (path, rec["state"]))
    return 0


def cmd_transition(path, new_state):
    if new_state not in STATES:
        print("REFUSED: unknown target state: %s" % new_state)
        return 2
    rec = load_json(path)
    errs = structural_errors(rec)
    if errs:
        for e in errs:
            print("REFUSED: %s" % e)
        return 2
    if new_state == "VERIFIED":
        gate = verified_gate_errors(rec)
        if gate:
            for e in gate:
                print(e)
            return 2
    if new_state == "REPORT_READY" and rec["state"] != "VERIFIED":
        print("REFUSED: REPORT_READY requires current state VERIFIED "
              "(current: %s)" % rec["state"])
        return 2
    old = rec["state"]
    rec["state"] = new_state
    save_json(path, rec)
    print("OK: %s -> %s" % (old, new_state))
    return 0


def cmd_add(registry_path, finding_path):
    rec = load_json(finding_path)
    errs = structural_errors(rec)
    if errs:
        for e in errs:
            print("REFUSED: %s" % e)
        return 2
    registry = []
    if os.path.exists(registry_path):
        registry = load_json(registry_path)
        if not isinstance(registry, list):
            print("REFUSED: registry is not a JSON list: %s" % registry_path)
            return 2
    h = finding_hash(rec)
    for existing in registry:
        if finding_hash(existing) == h:
            print("REFUSED: duplicate finding (program=%s asset=%s title=%s) "
                  "hash=%s" % (rec["program"], rec["asset"], rec["title"], h[:12]))
            return 2
    rec["_hash"] = h
    registry.append(rec)
    save_json(registry_path, registry)
    print("OK: added finding hash=%s (registry size=%d)" % (h[:12], len(registry)))
    return 0


def cmd_list(registry_path):
    if not os.path.exists(registry_path):
        print("registry does not exist: %s" % registry_path)
        return 1
    registry = load_json(registry_path)
    for rec in registry:
        print("%s | %s | %s | %s" % (
            rec.get("state", "?"), rec.get("program", "?"),
            rec.get("asset", "?"), rec.get("title", "?")))
    print("count: %d" % len(registry))
    return 0


USAGE = __doc__


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(USAGE)
        return 0 if len(argv) >= 2 else 1
    cmd = argv[1]
    try:
        if cmd == "check" and len(argv) == 3:
            return cmd_check(argv[2])
        if cmd == "transition" and len(argv) == 4:
            return cmd_transition(argv[2], argv[3])
        if cmd == "add" and len(argv) == 4:
            return cmd_add(argv[2], argv[3])
        if cmd == "list" and len(argv) == 3:
            return cmd_list(argv[2])
    except (OSError, json.JSONDecodeError) as exc:
        print("ERROR: %s" % exc)
        return 1
    print(USAGE)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
