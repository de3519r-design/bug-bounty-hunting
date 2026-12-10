"""Adapter registry: name -> adapter class, built from config/tools.json."""
import importlib, json, os

def all_adapters(bin_dir=None):
    from .base import DEFAULT_BIN_DIR
    out = {}
    for name in ("subfinder","httpx","katana","nuclei","naabu","ffuf","dalfox",
                 "sqlmap","gitleaks","trufflehog","trivy","amass","kiterunner",
                 "semgrep","wafw00f"):
        mod = importlib.import_module(".%s" % name, __package__)
        cls = getattr(mod, name.capitalize() + "Adapter")
        out[name] = cls(bin_dir=bin_dir) if bin_dir else cls()
    return out

def health_report(bin_dir=None):
    return {name: a.health() for name, a in all_adapters(bin_dir).items()}
