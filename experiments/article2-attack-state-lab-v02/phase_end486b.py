"""Passive retirement of a closed job with pre-enrolled outside writes.

No new members, unrelated assignments or unregistered transfers are allowed
after closure. Retirement changes only the old subscription, never its phase.
"""
from time import perf_counter_ns

RULES = ('root', 'job', 'receipt', 'joint', 'handles')


class Retirement:
    """One reader. Identity is the enrollment object, never a slot or role."""
    def __init__(self, owner, sibling, member_count):
        if (owner is None or sibling is None or owner is sibling or
                type(member_count) is not int or member_count < 1):
            raise ValueError('distinct subscriptions and known members required')
        self.owner = owner
        self.sibling = sibling
        self.count = member_count
        self.closed = False
        self.pending = set()
        self.stamps = {}
        self.live = {rule: {owner, sibling} for rule in RULES}

    def accept(self, owner):
        if self.closed or owner is not self.owner:
            raise ValueError('outside the enrollment')
        key = object()
        self.pending.add(key)
        return key

    def close(self, owner):
        if self.closed or owner is not self.owner:
            raise ValueError('wrong closure')
        self.closed = True

    def receipt(self, owner, key):
        if owner is not self.owner or key not in self.pending:
            return False
        self.pending.remove(key)
        return True

    def sample(self, owner, total, active, signaled, clock=perf_counter_ns):
        if (owner is not self.owner or type(total) is not int or total != self.count
                or type(active) is not int or not 0 <= active <= total or
                type(signaled) is not tuple or len(signaled) != total or
                any(type(x) is not bool for x in signaled)):
            raise ValueError('invalid closed group sample')
        if not self.closed:
            return
        delivered = not self.pending
        ready = (signaled[0], active == 0, delivered,
                 active == 0 and delivered, all(signaled) and delivered)
        for rule, ok in zip(RULES, ready, strict=True):
            if ok and rule not in self.stamps:
                self.live[rule].remove(owner)
                self.stamps[rule] = clock()

    def retained(self):
        return all(self.sibling in x for x in self.live.values())
