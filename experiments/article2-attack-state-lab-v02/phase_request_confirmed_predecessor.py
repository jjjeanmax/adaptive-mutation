"""Join key-local histories once, with causal evidence and a single successor.

Input per recording epoch is the trusted append-only stream from OpeningLedger.
No optional linkage can overrule a known discontinuity. A key is single-use.
"""
from phase_request_opening_ledger import Authorization, OpeningLedger, Receipt, _word


class Continuity:
    def __init__(self, *, allow_ties=False):
        if type(allow_ties) is not bool:
            raise ValueError('ordering')
        self.allow_ties = allow_ties
        self.ledger = OpeningLedger()
        self.latest = {}
        self.successors = {}
        self.withdrawn = set()

    def register(self, message):
        self.ledger.register(message)
        if type(message) is Authorization and message.ok and message.before != message.after:
            self.ledger._add(self.successors, message.before, message.token)

    def discontinuity(self, at):
        self.ledger.discontinuity(at)
        self.latest.clear()
        self.successors.clear()

    def issue(self, at, site, key, token):
        if not _word(token) or key in self.withdrawn:
            raise ValueError('invalid token or reuse after replacement')
        pair = self.ledger.first(at, site, key)
        self.latest[key] = (at, token)
        if pair is None:
            return None
        a, receipt = pair
        old = a.before
        if old in self.withdrawn or self.successors.get(old) != a.token:
            return None
        # The old key has been replaced even if the last operation is unconfirmed.
        self.withdrawn.add(old)
        previous = self.latest.pop(old, None)
        if previous is None:
            return None
        stamp, prior_token = previous
        if stamp > a.stamp or (stamp == a.stamp and not self.allow_ties):
            return None
        notice = self.ledger.receipts.get(prior_token)
        if (type(notice) is not Receipt or notice.before != old or notice.after != old
                or not stamp <= notice.stamp <= notice.received < at):
            return None
        # Confirmation of completion is required. Failed earlier operations
        # are part of the history and retain their observed failure status.
        return a, receipt
