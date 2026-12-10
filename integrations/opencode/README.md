# OpenCode integration — DOCUMENTED, NOT INSTALLED

Status (verified 2026-12-10): the OpenCode binary is **absent** on this
machine (checked PATH, ~/.opencode/bin, /usr/local, /opt, npm globals,
~/.bun/bin; only leftover state at ~/.local/share/opencode/ from
2026-11-28). This framework therefore does NOT claim an OpenCode
integration.

What would integrate, once OpenCode is installed:
- SKILL.md / SKILL-critical.md are plain Markdown skill files and can be
  loaded by any agent runtime that reads skill documents.
- All framework CLIs (bbx, hunt.sh, scripts/) are ordinary subprocesses an
  OpenCode-driven agent can call; the policy gate (core/permissions.py +
  XEIRAN registry) applies regardless of which agent drives.

Until the binary is present and a load test passes, this file is the whole
integration: an honest note, not a loader.
