"""semgrep adapter (local). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class SemgrepAdapter(BaseAdapter):
    name = "semgrep"
    binary = "semgrep"
    mode = "local"
    version_args = ('--version',)
    def build_command(self, path=None, config="auto", **kw):
            if not path: raise ValueError("path required")
            return [self.path(),"--config",config,"--json",path]
