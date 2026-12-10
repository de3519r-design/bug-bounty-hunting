"""Base adapter contract for every external tool.

An adapter provides: availability check, version detection, input
validation, safe command construction (argv lists, never shell strings),
timeout-bounded execution, output parsing, error classification, and an
honest status. Active adapters REFUSE to run without a GatePass object from
core.permissions — there is no flag to skip that.
"""
import os, subprocess
from core.exceptions import PolicyDenied, ToolUnavailable

DEFAULT_BIN_DIR = os.path.expanduser("~/workspace/bugbounty/tools/bin")

KNOWN_LIMITS = {
    "katana": ("UNAVAILABLE", "Re-verified 2026-12-10: 40s run against a verified-live localhost mock produced 0 URLs and no output (XEIRAN incident #7); excluded from automated stages."),
    "naabu": ("UNAVAILABLE", "Re-verified 2026-12-10: connect scan (-s c) against a verified-live localhost port produced no output in 30s; port scanning is not functional in this sandbox."),
    "subfinder": ("LIMITED", "Re-verified 2026-12-10: run for example.com completes in ~12ms with 0 results — passive sources unreachable through sandbox egress (XEIRAN incident #4); CT-log fallback is used for real recon."),
    "nuclei": ("LIMITED", "Re-verified 2026-12-10: binary healthy and the official -update-templates flow reaches the version check (latest v10.5.4) but delivers 0 template files through this egress; no release asset exists for the templates repo. Template scans cannot run here."),
}

class BaseAdapter:
    name = "base"
    binary = None            # file name inside the tools bin dir
    mode = "local"           # passive | active | local
    version_args = ("--version",)
    def __init__(self, bin_dir=None):
        self.bin_dir = bin_dir or DEFAULT_BIN_DIR

    # -- identity / availability ------------------------------------------
    def path(self):
        if self.binary and "/" in self.binary:
            # e.g. sqlmap ships as tools/sqlmap/sqlmap.py inside the tools checkout
            return os.path.join(os.path.dirname(self.bin_dir), self.binary)
        return os.path.join(self.bin_dir, self.binary or "")

    def available(self):
        p = self.path()
        return bool(p) and os.path.isfile(p) and os.access(p, os.X_OK)

    def known_status(self):
        return KNOWN_LIMITS.get(self.name, ("WORKING", ""))

    def version(self, timeout=60):
        if not self.available():
            raise ToolUnavailable("%s binary not found at %s" % (self.name, self.path()))
        try:
            p = subprocess.run([self.path()] + list(self.version_args),
                               capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ToolUnavailable("%s version probe timed out (possible hang)" % self.name)
        except OSError as e:
            raise ToolUnavailable("%s cannot execute: %s" % (self.name, e))
        out = ((p.stdout or "") + (p.stderr or "")).strip()
        if not out:
            raise ToolUnavailable("%s produced no version output (rc=%d)" % (self.name, p.returncode))
        lines = [l for l in out.splitlines() if l.strip()]
        return (lines[0] if lines else "")[:120]

    def health(self):
        status, note = self.known_status()
        info = {"tool": self.name, "mode": self.mode, "available": self.available(),
                "status": status, "note": note, "version": None}
        if info["available"] and status != "UNAVAILABLE":
            try:
                info["version"] = self.version()
            except ToolUnavailable as e:
                info["status"] = "UNAVAILABLE"
                info["note"] = str(e)
        return info

    # -- execution ----------------------------------------------------------
    def build_command(self, **kwargs):
        raise NotImplementedError

    def run(self, gatepass=None, timeout=300, **kwargs):
        """Execute. Active tools require a GatePass for THIS tool; the pass is
        checked before any argv is built. Returns (exit_code, stdout, stderr)
        and classifies timeout/hang as ToolUnavailable."""
        if self.mode == "active":
            if gatepass is None:
                raise PolicyDenied("%s is an active tool: a GatePass is required" % self.name)
            if getattr(gatepass, "tool", None) != self.name:
                raise PolicyDenied("GatePass was issued for %r, not %r"
                                   % (getattr(gatepass, "tool", None), self.name))
        status, note = self.known_status()
        if status == "UNAVAILABLE":
            raise ToolUnavailable("%s is UNAVAILABLE: %s" % (self.name, note))
        if not self.available():
            raise ToolUnavailable("%s binary not found at %s" % (self.name, self.path()))
        argv = self.build_command(**kwargs)
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ToolUnavailable("%s timed out after %ss" % (self.name, timeout))
        return p.returncode, p.stdout or "", p.stderr or ""

    def parse_output(self, stdout):
        """Default parser: non-empty lines. Adapters override for JSON."""
        return [l for l in (stdout or "").splitlines() if l.strip()]
