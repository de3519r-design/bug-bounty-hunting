"""sqlmap adapter (active). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class SqlmapAdapter(BaseAdapter):
    name = "sqlmap"
    binary = "sqlmap"
    mode = "active"
    version_args = ('--version',)
    def build_command(self, url=None, **kw):
            if not url: raise ValueError("url required")
            return ["python3", self.path(), "-u", url, "--batch", "--level", "1", "--risk", "1"]
