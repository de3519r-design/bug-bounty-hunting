"""kiterunner adapter (active). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class KiterunnerAdapter(BaseAdapter):
    name = "kiterunner"
    binary = "kr"
    mode = "active"
    version_args = ('-h',)
    def build_command(self, url=None, **kw):
            if not url: raise ValueError("url required")
            return [self.path(),"scan",url]
