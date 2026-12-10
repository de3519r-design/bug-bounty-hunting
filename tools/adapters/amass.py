"""amass adapter (passive). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class AmassAdapter(BaseAdapter):
    name = "amass"
    binary = "amass"
    mode = "passive"
    version_args = ('-version',)
    def build_command(self, domain=None, **kw):
            if not domain: raise ValueError("domain required")
            return [self.path(),"enum","-passive","-d",domain]
