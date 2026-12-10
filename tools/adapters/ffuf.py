"""ffuf adapter (active). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class FfufAdapter(BaseAdapter):
    name = "ffuf"
    binary = "ffuf"
    mode = "active"
    version_args = ('-V',)
    def build_command(self, url=None, wordlist=None, **kw):
            if not url or not wordlist: raise ValueError("url and wordlist required")
            return [self.path(),"-u",url,"-w",wordlist,"-s"]
