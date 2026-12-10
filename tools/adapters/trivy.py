"""trivy adapter (local). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class TrivyAdapter(BaseAdapter):
    name = "trivy"
    binary = "trivy"
    mode = "local"
    version_args = ('--version',)
    def build_command(self, path=None, **kw):
            if not path: raise ValueError("path required")
            return [self.path(),"fs","--quiet","--format","json",path]
