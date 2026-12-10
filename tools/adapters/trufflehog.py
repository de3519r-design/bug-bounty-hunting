"""trufflehog adapter (local). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class TrufflehogAdapter(BaseAdapter):
    name = "trufflehog"
    binary = "trufflehog"
    mode = "local"
    version_args = ('--version',)
    def build_command(self, path=None, **kw):
            if not path: raise ValueError("path required")
            return [self.path(),"filesystem",path,"--json"]
