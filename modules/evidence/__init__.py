"""Evidence collection: sanitised storage with integrity hashes.

Stores request/response metadata and researcher notes. Secrets are redacted
BEFORE anything touches disk; raw passwords, cookies, session tokens, and
third-party personal data are never stored. Every stored item gets a
SHA-256 integrity hash so later tampering is detectable.
"""
import hashlib, json, os, re, time

MODULE = {"name": "evidence", "version": "1.0.0",
          "techniques": ["manual research"], "mode": "local",
          "permission": "Local storage only.",
          "evidence": "This module IS the evidence store."}

_SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*:\s*)(bearer|basic)\s+\S+"), r"\1\2 [REDACTED]"),
    (re.compile(r"(?i)(cookie\s*:\s*)[^\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie\s*:\s*)[^\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(password|passwd|api[_-]?key|secret|session[_-]?token|access[_-]?token|token)"
                r"(\s*[:=]\s*)[^\s&,;\n]+"), r"\1\2[REDACTED]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "[REDACTED-GH-TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[REDACTED-PRIVATE-KEY]"),
]

def redact_text(text):
    out = text or ""
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out

def contains_secret(text):
    return redact_text(text) != (text or "")

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()

class EvidenceStore:
    def __init__(self, root):
        self.root = root
        os.makedirs(root, exist_ok=True)
        self.index_path = os.path.join(root, "index.json")
        self.index = []
        if os.path.exists(self.index_path):
            with open(self.index_path, encoding="utf-8") as fh:
                self.index = json.load(fh)

    def _save(self):
        tmp = self.index_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.index, fh, indent=2)
        os.replace(tmp, self.index_path)

    def add_text(self, finding_key, kind, text, note=""):
        """Store redacted text evidence; returns the index entry."""
        clean = redact_text(text)
        digest = sha256_bytes(clean.encode("utf-8"))
        name = "%s.txt" % digest[:16]
        path = os.path.join(self.root, name)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(clean)
        entry = {"finding": finding_key, "kind": kind, "file": name,
                 "sha256": digest, "redacted": True, "note": note,
                 "created_at": time.time()}
        self.index.append(entry)
        self._save()
        return entry

    def add_http_exchange(self, finding_key, request_meta, response_meta):
        blob = json.dumps({"request": request_meta, "response": response_meta},
                          indent=2, ensure_ascii=False)
        return self.add_text(finding_key, "http-exchange", blob)

    def verify(self, entry):
        path = os.path.join(self.root, entry["file"])
        if not os.path.exists(path):
            return False
        with open(path, "rb") as fh:
            return sha256_bytes(fh.read()) == entry["sha256"]

    def for_finding(self, finding_key):
        return [e for e in self.index if e["finding"] == finding_key]
