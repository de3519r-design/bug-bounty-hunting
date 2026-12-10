"""Module registry with dynamic loading.

Modules are packages under modules/ that expose a MODULE dict:
    {"name": ..., "version": ..., "techniques": [...], "mode": "passive|active|local"}
The registry discovers them without importing heavy code paths up front,
loads on demand, and reports honest load errors instead of swallowing them.
"""
import importlib, os, pkgutil, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULES_DIR = os.path.join(REPO, "modules")

def discover(modules_dir=None):
    """Return sorted module package names found under modules/."""
    base = modules_dir or MODULES_DIR
    names = []
    if os.path.isdir(base):
        for entry in sorted(os.listdir(base)):
            full = os.path.join(base, entry)
            if os.path.isdir(full) and os.path.exists(os.path.join(full, "__init__.py")):
                names.append(entry)
    return names

def load(name, modules_dir=None):
    """Import modules.<name> and return its MODULE metadata dict.
    Raises ImportError with the real cause when the module is broken."""
    if REPO not in sys.path:
        sys.path.insert(0, REPO)
    mod = importlib.import_module("modules." + name)
    meta = getattr(mod, "MODULE", None)
    if not isinstance(meta, dict) or "name" not in meta:
        raise ImportError("module %s does not expose a valid MODULE dict" % name)
    return mod, meta

def catalogue(modules_dir=None):
    """Metadata for every discoverable module; load errors are reported,
    never hidden: entries carry status ok|error and the error text."""
    out = []
    for name in discover(modules_dir):
        try:
            _, meta = load(name, modules_dir)
            out.append({"name": name, "status": "ok", "meta": meta})
        except Exception as e:  # surfaced, not swallowed
            out.append({"name": name, "status": "error", "error": str(e)})
    return out
