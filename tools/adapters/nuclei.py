"""nuclei adapter (active). See tools/adapters/base.py for the contract."""
from .base import BaseAdapter, ToolUnavailable

class NucleiAdapter(BaseAdapter):
    name = "nuclei"
    binary = "nuclei"
    mode = "active"
    version_args = ('-version',)
    def build_command(self, targets_file=None, rate=2, user_agent=None, **kw):
            if not targets_file: raise ValueError("targets_file required")
            argv=[self.path(),"-l",targets_file,"-rl",str(rate),"-silent","-severity","high,critical"]
            if user_agent: argv += ["-H", "User-Agent: " + user_agent]
            return argv
