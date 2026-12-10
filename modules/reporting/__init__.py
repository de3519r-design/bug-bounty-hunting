"""Reporting engine: extends lib/report.py with CSV inventory export and
HTML rendering. Reports are generated ONLY for VERIFIED-or-later findings;
the refusal lives in lib/report.py and is inherited here.
"""
import csv, html, importlib.util, io, os

MODULE = {"name": "reporting", "version": "1.0.0",
          "techniques": ["manual research"], "mode": "local",
          "permission": "Local generation from verified records only.",
          "evidence": "Reports cite the finding's evidence reference verbatim."}

_LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "lib", "report.py")
_spec = importlib.util.spec_from_file_location("bbh_report", _LIB)
report_lib = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(report_lib)

build_report = report_lib.build_report

def render_markdown(report):
    """Markdown via lib/report.py's renderer (single source of truth)."""
    return report_lib.to_markdown(report)

def render_html(report):
    md = render_markdown(report)
    body = html.escape(md)
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'>"
            "<title>%s</title></head><body><pre>%s</pre></body></html>"
            % (html.escape(report["title"]), body))

def inventory_csv(records):
    buf = io.StringIO()
    wtr = csv.writer(buf)
    wtr.writerow(["program", "asset", "title", "classification", "state"])
    for r in records:
        wtr.writerow([r.get("program", ""), r.get("asset", ""), r.get("title", ""),
                      r.get("classification", ""), r.get("state", "")])
    return buf.getvalue()
