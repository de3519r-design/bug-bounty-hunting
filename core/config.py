"""Configuration manager: loads and validates the JSON configs in config/.

No third-party YAML dependency: configs are JSON (a YAML subset), parsed by
the standard library and validated against explicit rules here.
"""
import json, os
from .exceptions import ConfigError

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_DIR = os.path.join(REPO, "config")
REQUIRED_DEFAULT_KEYS = ("concurrency", "task_timeout_seconds",
                         "retry_max_attempts", "retry_backoff_seconds")

def _load(path):
    if not os.path.exists(path):
        raise ConfigError("config file not found: %s" % path)
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as e:
        raise ConfigError("invalid JSON in %s: %s" % (path, e))

def load_config(name="default", config_dir=None):
    cfg = _load(os.path.join(config_dir or CONFIG_DIR, name + ".json"))
    if name == "default":
        validate_default(cfg)
    return cfg

def validate_default(cfg):
    for key in REQUIRED_DEFAULT_KEYS:
        if key not in cfg:
            raise ConfigError("default config missing key: %s" % key)
    if not (isinstance(cfg["concurrency"], int) and cfg["concurrency"] >= 1):
        raise ConfigError("concurrency must be a positive integer")
    if cfg["task_timeout_seconds"] <= 0:
        raise ConfigError("task_timeout_seconds must be positive")
    return True

def load_tools(config_dir=None):
    return _load(os.path.join(config_dir or CONFIG_DIR, "tools.json"))["tools"]

def load_severity(config_dir=None):
    return _load(os.path.join(config_dir or CONFIG_DIR, "severity.json"))

def validate_program_config(cfg):
    """Validate a per-program config dict (shape of examples/program-config.json).
    Returns a list of problems; empty list means structurally valid. Semantic
    gates (unverified status, null cap) are enforced by core/permissions.py."""
    problems = []
    for key in ("program_id", "verification_status", "allowed_tools",
                "allowed_techniques", "scope_roots"):
        if key not in cfg:
            problems.append("missing key: %s" % key)
    status = cfg.get("verification_status")
    if status not in ("verified", "verified-with-gaps", "unverified", "example"):
        problems.append("unknown verification_status: %r" % status)
    cap = cfg.get("rate_limit_rps_per_host")
    if cap is not None and not (isinstance(cap, int) and cap > 0):
        problems.append("rate_limit_rps_per_host must be a positive int or null")
    return problems
