"""subfinder adapter (passive). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class SubfinderAdapter(BaseAdapter):
    name = "subfinder"
    binary = "subfinder"
    mode = "passive"
    version_args = ('-version',)
    def build_command(self, domain=None, **kw):
            if not domain: raise ValueError("domain required")
            return [self.path(), "-d", domain, "-silent"]
