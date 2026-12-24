"""Passive experiment on role and *client-side* stage support, not attack labels.

Events enter in receipt order in one externally partitioned session. A session
key is never a feature. Fit with labelled training sessions only and seal the
dictionary before querying it. This is a finite support estimate, not a
guarantee that a previously unseen role cannot occur.
"""
from collections import defaultdict
from types import MappingProxyType

ROLES = frozenset(('routine', 'participant'))
STAGES = frozenset(('routine', 'before', 'discover', 'collect', 'transition', 'pivot', 'done'))


def signature(method, status, size):
    if (not isinstance(method, str) or not method or type(status) is not int
            or not 100 <= status <= 599 or type(size) is not int or size < 0):
        raise ValueError('bad response')
    return method, status, 1 << (size.bit_length() - 1) if size else 0


def role(stage):
    if stage not in STAGES:
        raise ValueError('bad stage')
    return 'routine' if stage == 'routine' else 'participant'


class Support:
    """Set of outcomes observed for the same anonymous prefix, or all if absent."""

    def __init__(self, examples, history=True):
        self.history = history
        bank = defaultdict(set)
        for prefix, stage in examples:
            if stage not in STAGES or not prefix:
                raise ValueError('bad example')
            bank[self._key(prefix)].add(stage)
        self.bank = MappingProxyType({k: frozenset(v) for k, v in bank.items()})

    def _key(self, prefix):
        return tuple(prefix if self.history else prefix[-1:])

    def predict(self, prefix):
        observed = self.bank.get(self._key(prefix))
        stages = observed or STAGES
        return frozenset(map(role, stages)), stages, observed is not None


class SuffixSupport(Support):
    """Check all training histories with the longest matching suffix."""
    def __init__(self, examples):
        samples = [(p[i:], y) for p, y in examples for i in range(len(p))]
        super().__init__(samples)
        self.limit = max(map(len, self.bank), default=0)

    def predict(self, prefix):
        for size in range(min(len(prefix), self.limit), 0, -1):
            part = prefix[-size:]
            if tuple(part) in self.bank:
                roles, stages, _ = super().predict(part)
                return roles, stages, size == len(prefix)
        return ROLES, STAGES, False
