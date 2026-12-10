"""dalfox adapter (active). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class DalfoxAdapter(BaseAdapter):
    name = "dalfox"
    binary = "dalfox"
    mode = "active"
    version_args = ('version',)
    def build_command(self, url=None, **kw):
            if not url: raise ValueError("url required")
            return [self.path(),"url",url,"--silence"]
