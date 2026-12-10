"""Business-logic research framework: workflow mapping, state-transition
analysis, and hypothesis tracking on models/mock data. No real transactions,
payments, or production data changes are performed by this module.
"""
import json

MODULE = {"name": "business_logic", "version": "1.1.0",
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

# ---------------------------------------------------------------------------
# v1.1.0 additions: sequence-bypass derivation from the state model and
# cross-account workflow scenarios. Model-level analysis only.
# ---------------------------------------------------------------------------

def sequence_bypass_cases(workflow, roles):
    """Derive step-skipping cases from a Workflow: a case exists where a
    role can legally make a LATE transition but reaching that state is
    supposed to require earlier steps — i.e. the direct edge (from, to) is
    illegal for the role while a longer allowed path exists. Each case asks
    the tester to attempt the direct transition out of order."""
    from collections import deque
    cases = []
    allowed = {(f, t): r for (f, t, r) in workflow.transitions}
    for role in roles:
        edges = {(f, t) for (f, t, r) in workflow.transitions if r == role}
        # shortest allowed path length between every pair for this role
        def path_len(src, dst):
            seen, queue = {src}, deque([(src, 0)])
            while queue:
                node, d = queue.popleft()
                if node == dst:
                    return d
                for (f, t) in edges:
                    if f == node and t not in seen:
                        seen.add(t)
                        queue.append((t, d + 1))
            return None
        for frm in workflow.states:
            for to in workflow.states:
                if frm == to or (frm, to) in edges:
                    continue
                plen = path_len(frm, to)
                if plen and plen >= 2:
                    cases.append({"workflow": workflow.name, "role": role,
                                  "from": frm, "to": to,
                                  "allowed_path_length": plen,
                                  "case": "attempt-direct-transition",
                                  "expected": "REJECTED: state must be "
                                              "reached through the %d-step "
                                              "path" % plen,
                                  "data": "canary-only"})
    return cases


def cross_account_scenarios(workflow_name, accounts=("alice", "bob")):
    """Standard two-account interference scenarios for a multi-step
    workflow. Scenarios are review tasks on canary data only."""
    a, b = (list(accounts) + ["alice", "bob"])[:2]
    descriptions = {
        "mid-flow-takeover":
            "%s starts the workflow; %s attempts to view or continue "
            "%s's in-progress instance" % (a, b, a),
        "completion-by-other":
            "%s performs all steps but the last; %s attempts the final "
            "transition" % (a, b),
        "shared-resource-contention":
            "both accounts act on the same canary object in the same step "
            "window; totals and state must stay consistent",
        "transfer-race":
            "%s transfers the canary object to %s while %s has a workflow "
            "step in flight on it" % (a, b, a),
    }
    return [{"workflow": workflow_name, "case": name,
             "description": desc, "actors": [a, b],
             "expected": "each account can only affect its own workflow "
                         "instances",
             "data": "canary-only"}
            for name, desc in descriptions.items()]
