"""Structured JSON-lines logging with secret redaction.

Usage:
    from core.logging_setup import get_logger
    log = get_logger("recon", logfile="data/run.log")
    log.info("stage done", extra={"event": {"stage": "httpx", "hosts": 12}})
Secrets are redacted by key name before anything is written.
"""
import json, logging, os, re, sys

REDACT_KEYS = ("password", "passwd", "token", "cookie", "authorization",
               "api_key", "apikey", "secret", "session")
REDACT_VALUE = re.compile(r"(?i)(bearer\s+|basic\s+)?[A-Za-z0-9_\-]{24,}")

def redact(obj):
    """Return a copy of obj with secret-looking keys/values redacted."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if any(s in str(k).lower() for s in REDACT_KEYS):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str) and REDACT_VALUE.fullmatch(obj.strip() or " "):
        return "[REDACTED]"
    return obj

class JsonFormatter(logging.Formatter):
    def format(self, record):
        payload = {"ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
                   "level": record.levelname, "logger": record.name,
                   "msg": record.getMessage()}
        event = getattr(record, "event", None)
        if isinstance(event, dict):
            payload["event"] = redact(event)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)

def get_logger(name="bbh", logfile=None, level="INFO", max_bytes=1048576):
    logger = logging.getLogger("bbh." + name)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False
    if logger.handlers:
        return logger
    fmt = JsonFormatter()
    sh = logging.StreamHandler(sys.stderr); sh.setFormatter(fmt)
    logger.addHandler(sh)
    if logfile:
        os.makedirs(os.path.dirname(os.path.abspath(logfile)), exist_ok=True)
        if os.path.exists(logfile) and os.path.getsize(logfile) > max_bytes:
            os.replace(logfile, logfile + ".1")
        fh = logging.FileHandler(logfile); fh.setFormatter(fmt)
        logger.addHandler(fh)
    return logger
