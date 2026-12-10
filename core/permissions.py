"""Policy gate bridge: the single place active work asks for permission.

A GatePass is issued only when ALL of these hold:
  1. the program config is structurally valid (core.config);
  2. its verification_status is not "unverified";
  3. the tool is in allowed_tools and the technique in allowed_techniques,
     and the technique is not in prohibited_techniques;
  4. when a XEIRAN registry path is supplied, `xeiran.py research permission
     check` returns ALLOWED for the technique (DENIED / RESTRICTED / unknown /
     registry error all refuse);
  5. requesting (active) techniques additionally require a non-null rate cap
     and a non-empty required_user_agent.
Anything else raises PolicyDenied. There is no bypass flag.
"""
import json, os, subprocess, sys
from .config import validate_program_config
from .exceptions import PolicyDenied

ACTIVE_MODES = ("active",)

class GatePass:
    def __init__(self, program_id, tool, technique, user_agent, rate_cap):
        self.program_id = program_id
        self.tool = tool
        self.technique = technique
        self.user_agent = user_agent
        self.rate_cap = rate_cap
    def __repr__(self):
        return "GatePass(program=%r, tool=%r, technique=%r, cap=%r)" % (
            self.program_id, self.tool, self.technique, self.rate_cap)

def _xeiran_permission(program_id, technique, xeiran_path, db=None):
    cmd = [sys.executable, xeiran_path, "research", "permission", "check",
           "--program", program_id, "--technique", technique]
    env = dict(os.environ)
    if db:
        env["XEIRAN_DB"] = db
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise PolicyDenied("XEIRAN registry unreachable: %s" % e)
    lines = [l.strip() for l in (p.stdout or "").splitlines() if l.strip()]
    verdict = lines[0].upper() if lines else ""
    if p.returncode != 0 or verdict != "ALLOWED":
        raise PolicyDenied("XEIRAN registry verdict for technique %r is %r "
                           "(rc=%s); only an explicit ALLOWED passes"
                           % (technique, verdict or "?", p.returncode))
    return True

def check(program_cfg, tool, technique, tool_mode="active",
          xeiran_path=None, xeiran_db=None, require_registry=False):
    """Return a GatePass or raise PolicyDenied. tool_mode comes from the
    adapter's passive/active classification in config/tools.json."""
    problems = validate_program_config(program_cfg)
    if problems:
        raise PolicyDenied("invalid program config: %s" % "; ".join(problems))
    if program_cfg.get("verification_status") == "unverified":
        raise PolicyDenied("program %s is unverified; all work refused"
                           % program_cfg.get("program_id"))
    if tool not in program_cfg.get("allowed_tools", []):
        raise PolicyDenied("tool %r not in allowed_tools for %s"
                           % (tool, program_cfg.get("program_id")))
    if technique in program_cfg.get("prohibited_techniques", []):
        raise PolicyDenied("technique %r is PROHIBITED for %s"
                           % (technique, program_cfg.get("program_id")))
    if technique not in program_cfg.get("allowed_techniques", []):
        raise PolicyDenied("technique %r not in allowed_techniques for %s"
                           % (technique, program_cfg.get("program_id")))
    if tool_mode in ACTIVE_MODES:
        if program_cfg.get("rate_limit_rps_per_host") is None:
            raise PolicyDenied("requesting stage but rate cap is null (fail closed)")
        if not (program_cfg.get("required_user_agent") or "").strip():
            raise PolicyDenied("requesting stage but required_user_agent is empty (fail closed)")
    if xeiran_path:
        _xeiran_permission(program_cfg["program_id"], technique, xeiran_path, xeiran_db)
    elif require_registry:
        raise PolicyDenied("XEIRAN registry check required but no registry path given")
    return GatePass(program_cfg["program_id"], tool, technique,
                    program_cfg.get("required_user_agent"),
                    program_cfg.get("rate_limit_rps_per_host"))
