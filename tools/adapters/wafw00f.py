"""wafw00f adapter (active). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class Wafw00fAdapter(BaseAdapter):
    name = "wafw00f"
    binary = "wafw00f"
    mode = "active"
    version_args = ('--version',)
    def build_command(self, url=None, **kw):
            if not url: raise ValueError("url required")
            return [self.path(),url]
