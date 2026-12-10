"""httpx adapter (active). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class HttpxAdapter(BaseAdapter):
    name = "httpx"
    binary = "httpx"
    mode = "active"
    version_args = ('-version',)
    def build_command(self, targets_file=None, rate=2, user_agent=None, **kw):
            if not targets_file: raise ValueError("targets_file required")
            argv=[self.path(),"-l",targets_file,"-silent","-threads","5","-rate-limit",str(rate)]
            if user_agent: argv += ["-H", "User-Agent: " + user_agent]
            return argv
