"""gitleaks adapter (local). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class GitleaksAdapter(BaseAdapter):
    name = "gitleaks"
    binary = "gitleaks"
    mode = "local"
    version_args = ('version',)
    def build_command(self, path=None, **kw):
            if not path: raise ValueError("path required")
            return [self.path(),"detect","--source",path,"--no-git","-f","json","-r","/dev/stdout"]
