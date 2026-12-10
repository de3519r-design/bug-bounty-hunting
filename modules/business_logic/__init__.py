"""Business-logic research framework: workflow mapping, state-transition
analysis, and hypothesis tracking on models/mock data. No real transactions,
payments, or production data changes are performed by this module.
"""
import json

MODULE = {"name": "business_logic", "version": "1.0.0",
          "techniques": ["manual research"],
          "mode": "local",
          "permission": "Model/mock analysis needs no gate; exercising a live workflow needs a GatePass and test accounts.",
          "evidence": "Hypotheses live in the research DB / registry with their status history."}

class Workflow:
    """A named state machine: states + allowed transitions (from, to, role)."""
    def __init__(self, name, states, transitions):
        self.name = name
        self.states = list(states)
        self.transitions = list(transitions)  # (from_state, to_state, role)
    def allowed(self, frm, to, role):
        return (frm, to, role) in self.transitions
    def illegal_transitions(self, roles):
        """All (from, to, role) triples NOT in the allowed set — the review
        surface for state-transition flaws."""
        out = []
        for frm in self.states:
            for to in self.states:
                if frm == to:
                    continue
                for role in roles:
                    if not self.allowed(frm, to, role):
                        out.append((frm, to, role))
        return out
    def role_confusions(self):
        """Transitions allowed for a non-privileged role that reach a state
        another role reaches only via a longer path — review candidates."""
        return [t for t in self.transitions if t[2] in ("user", "guest")]

class HypothesisTracker:
    """Tracks business-logic hypotheses with status + rationale (persisted
    as JSON). A hypothesis is never a finding until validated elsewhere."""
    STATUSES = ("OPEN", "TESTING", "CONFIRMED", "REFUTED", "BLOCKED")
    def __init__(self):
        self.items = {}
    def add(self, hid, title, rationale):
        self.items[hid] = {"id": hid, "title": title,
                           "rationale": rationale, "status": "OPEN",
                           "history": []}
    def set_status(self, hid, status, note=""):
        if status not in self.STATUSES:
            raise ValueError("unknown status %r" % status)
        item = self.items[hid]
        item["history"].append({"from": item["status"], "to": status, "note": note})
        item["status"] = status
    def to_json(self):
        return json.dumps(self.items, indent=2)
    @classmethod
    def from_json(cls, text):
        t = cls(); t.items = json.loads(text); return t

REVIEW_AREAS = [
    "price/quantity manipulation at each workflow step (client vs server totals)",
    "coupon/discount stacking, reuse, and negative-value handling",
    "approval steps skippable by direct state transition",
    "ownership transfer without the current owner's consent step",
    "multi-step operations resumable out of order or replayed",
    "race conditions on balance/quota mutations (hypothesis only; test within program limits)",
]
