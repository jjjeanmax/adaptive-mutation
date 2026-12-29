"""Passive incident-level risk, with earlier evidence from other organizations.

A verdict is an assumed delayed reference, not a phase or an enforcement
decision. A sender supplies monotone availability times in an offline replay.
Object tokens are opaque and match only within one of three namespaces.
"""
from collections import Counter, defaultdict

CHANNELS = ('ip', 'url', 'file')
VARIANTS = ('base', 'all', 'without_ip', 'without_url', 'without_file', 'robust')


def _number(x):
    return type(x) is int and x >= 0


def _tokens(tokens):
    if (type(tokens) is not tuple or
            any(type(x) is not tuple or len(x) != 2 or x[0] not in CHANNELS
                or type(x[1]) is not str or not x[1].strip() for x in tokens)):
        raise ValueError('missing or invalid typed token')


def pool(h, n, positive, negative, robust=False):
    """Integer ratio of the estimate and raw number and balance of peer votes."""
    if not all(map(_number, (h, n, positive, negative))) or not 0 <= h <= n or not n:
        raise ValueError('invalid counts')
    k = positive + negative
    x, y = positive*n + 2*h, (k+2)*n
    if robust and k:
        # Removing a positive minimizes p and removing a negative maximizes p.
        a, b = (x-n, y-n) if positive else (x, y)
        c, d = (x, y-n) if negative else (x, y)
        x, y = (a,b) if 2*a > b else (c,d) if 2*c < d else (1,2)
    return x, y, k, positive-negative


class PeerHistory:
    """One ledger per delay. Never merge conflicting witnesses into a majority."""
    def __init__(self):
        self.base = defaultdict(Counter)
        self.index = defaultdict(dict)
        self.last = -1
        self.query = -1

    def add(self, org, signal, tokens, label, ready):
        if (not _number(ready) or ready < max(self.last, self.query) or
                not _number(org) or type(label) is not bool):
            raise ValueError('out-of-order or invalid reference')
        _tokens(tokens)
        self.base[signal][label] += 1
        for atom in tokens:
            votes = self.index[atom]
            votes[org] = votes.get(org, 0) | (2 if label else 1)
        self.last = ready

    def forecast(self, org, signal, tokens, at):
        if not _number(at) or at <= self.last or at < self.query or not _number(org):
            raise ValueError('future, tied or invalid observation')
        _tokens(tokens)
        self.query = at
        base = self.base.get(signal, {})
        h = base.get(True, 0) + 1
        n = h + base.get(False, 0) + 1
        output = [(h, n, 0, 0)]
        for hidden in (None, *CHANNELS):
            seen = {}
            for atom in tokens:
                if atom[0] != hidden:
                    for member, verdict in self.index.get(atom, {}).items():
                        if member != org:
                            seen[member] = seen.get(member, 0) | verdict
            tally = Counter(seen.values())
            output.append(pool(h, n, tally[2], tally[1]))
            if hidden is None:
                protected = pool(h, n, tally[2], tally[1], robust=True)
        return (*output, protected)
