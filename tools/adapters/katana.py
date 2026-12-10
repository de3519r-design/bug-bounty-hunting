"""katana adapter (active). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class KatanaAdapter(BaseAdapter):
    name = "katana"
    binary = "katana"
    mode = "active"
    version_args = ('-version',)
    def build_command(self, url=None, **kw):
            raise ToolUnavailable("katana is excluded from automated use (incident #7)")
