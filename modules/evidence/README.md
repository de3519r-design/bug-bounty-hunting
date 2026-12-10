# Module: evidence

**Purpose.** Structured evidence storage: sanitised HTTP exchanges, console
output, reproduction steps, tool versions, researcher notes — each item
SHA-256 hashed for integrity verification, indexed in `index.json`, and
mapped to its finding.

**Redaction.** Automatic, before write: Authorization/Cookie/Set-Cookie
headers, password/api-key/secret/session-token fields, AWS keys, GitHub
tokens, private-key blocks. `contains_secret()` lets callers refuse to log
unredacted material at all.

**Never stored raw:** passwords, cookies, API/session tokens, third-party
personal data. If a response contains a third party's data, stop and follow
the program's rules — do not store it.

**Tests.** `tests/unit/test_evidence.py` (redaction, hash verify, tamper
detection).
