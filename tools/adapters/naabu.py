"""naabu adapter (active). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class NaabuAdapter(BaseAdapter):
    name = "naabu"
    binary = "naabu"
    mode = "active"
    version_args = ('-version',)
    def build_command(self, host=None, **kw):
            raise ToolUnavailable("naabu raw-socket scanning is unavailable in this sandbox")
