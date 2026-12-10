"""Framework exceptions. Every refusal is a distinct type so callers and
tests can tell a policy denial from a crash."""

class BBHError(Exception):
    """Base class for all framework errors."""

class ConfigError(BBHError):
    """Configuration missing, malformed, or failing validation."""

class PolicyDenied(BBHError):
    """The policy gate refused an action. Fail-closed: this is the default
    outcome whenever permission is unclear, unknown, or unverifiable."""

class ScopeError(BBHError):
    """A target is outside the program scope or on the exclusion list."""

class ToolUnavailable(BBHError):
    """A tool binary is missing, hangs, or reported itself unavailable."""

class ValidationRefused(BBHError):
    """A finding state transition was refused by the validation engine."""

class TaskError(BBHError):
    """A task failed; carries the subprocess exit code when relevant."""
    def __init__(self, message, exit_code=None):
        super().__init__(message)
        self.exit_code = exit_code
