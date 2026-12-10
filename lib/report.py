#!/usr/bin/env python3
"""report.py — professional report generator for verified findings.

Reads a finding JSON record (see lib/validate.py for the lifecycle) and emits
a Markdown report plus a JSON copy. A report is generated ONLY for findings
in state VERIFIED (or later: REPORT_READY / SUBMITTED). Anything else is
refused — drafts for unverified leads are how false reports happen.

The generator never invents numbers: CVSS and expected bounty are emitted
only when the record itself carries them, otherwise as "not assessed".

Usage:
  report.py generate <finding.json> --out-md <file.md> --out-json <file.json>
  report.py generate <finding.json>            (prints Markdown to stdout)

Exit codes: 0 = generated, 2 = refused, 1 = usage / IO error.
"""

import argparse
import json
import sys


def load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def as_lines(value):
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def build_report(rec):
    cvss = rec.get("cvss")
    bounty = rec.get("expected_bounty")
    report = {
        "title": rec.get("title", ""),
        "summary": rec.get("summary", ""),
        "affected_asset": rec.get("asset", ""),
        "program": rec.get("program", ""),
        "scope_reference": rec.get("scope_ref", ""),
        "classification": rec.get("classification", ""),
        "severity": rec.get("severity", "not assessed"),
        "severity_justification": rec.get("severity_justification",
                                          "not assessed"),
        "cvss": cvss if cvss is not None else "not assessed",
        "expected_bounty": bounty if bounty is not None else "not assessed",
        "preconditions": as_lines(rec.get("preconditions")),
        "reproduction_steps": as_lines(rec.get("reproduction_steps")),
        "evidence": rec.get("evidence", ""),
        "security_impact": rec.get("impact", ""),
        "suggested_remediation": rec.get("remediation", ""),
        "state": rec.get("state", ""),
    }
    return report


def to_markdown(rep):
    lines = []
    lines.append("# %s" % rep["title"])
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(rep["summary"] or "(no summary recorded)")
    lines.append("")
    lines.append("## Affected asset")
    lines.append("")
    lines.append("- Asset: %s" % rep["affected_asset"])
    lines.append("- Program: %s" % rep["program"])
    lines.append("")
    lines.append("## Scope reference")
    lines.append("")
    lines.append(rep["scope_reference"] or "(none recorded)")
    lines.append("")
    lines.append("## Vulnerability classification")
    lines.append("")
    lines.append(rep["classification"])
    lines.append("")
    lines.append("## Severity justification")
    lines.append("")
    lines.append("- Severity: %s" % rep["severity"])
    lines.append("- Justification: %s" % rep["severity_justification"])
    lines.append("- CVSS: %s" % rep["cvss"])
    lines.append("")
    lines.append("## Preconditions")
    lines.append("")
    for item in rep["preconditions"] or ["(none recorded)"]:
        lines.append("- %s" % item)
    lines.append("")
    lines.append("## Reproduction steps")
    lines.append("")
    for i, step in enumerate(rep["reproduction_steps"], 1):
        lines.append("%d. %s" % (i, step))
    lines.append("")
    lines.append("## Evidence")
    lines.append("")
    lines.append("Evidence file: %s" % (rep["evidence"] or "(none)"))
    lines.append("")
    lines.append("## Security impact")
    lines.append("")
    lines.append(rep["security_impact"] or "(no impact recorded)")
    lines.append("")
    lines.append("## Suggested remediation")
    lines.append("")
    lines.append(rep["suggested_remediation"] or "(none recorded)")
    lines.append("")
    return "\n".join(lines)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd")
    gen = sub.add_parser("generate")
    gen.add_argument("finding")
    gen.add_argument("--out-md")
    gen.add_argument("--out-json")
    args = parser.parse_args(argv[1:])
    if args.cmd != "generate":
        parser.print_help()
        return 1
    try:
        rec = load_json(args.finding)
    except (OSError, json.JSONDecodeError) as exc:
        print("ERROR: %s" % exc)
        return 1
    if rec.get("state") not in ("VERIFIED", "REPORT_READY", "SUBMITTED"):
        print("REFUSED: reports are generated only for VERIFIED findings "
              "(state is %s)" % rec.get("state"))
        return 2
    rep = build_report(rec)
    md = to_markdown(rep)
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as fh:
            fh.write(md)
        print("OK: wrote %s" % args.out_md)
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        print("OK: wrote %s" % args.out_json)
    if not args.out_md and not args.out_json:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
