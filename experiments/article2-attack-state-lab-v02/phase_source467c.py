"""Source-side release rules for the local dummy-value study.

A new instance is required per enrollment. Mask and action use the same
prefix in the current call. A blocked request cannot provide its code.
"""
from collections import Counter, defaultdict

from phase_pending467b import build, Pending
from phase_scope467 import ALPHABET

RULES = ('open', 'copy', 'hold', 'direct', 'suffix', 'binary', 'six', 'no_codes')


class Suffix:
    """Longest supported suffix of up to five preceding kinds, before R."""
    def __init__(self, lines):
        counts = defaultdict(Counter)
        for line in lines:
            history = ''
            for op, _, q in line:
                if op == 'R':
                    for i in range(len(history)+1):
                        counts[history[i:]][q == 5] += 1
                history = (history + op)[-5:]
        # Training majority among reads. An exact tie leaves both possibilities.
        self.action = {key: 32 if c[True] > c[False] else 1 if c[True] < c[False] else 33
                       for key, c in counts.items()}

    def mask(self, history):
        for i in range(len(history)+1):
            if history[i:] in self.action:
                return self.action[history[i:]]
        return 63


def train(lines):
    lines = tuple(tuple(a) for a in lines)
    binary = [[(o, k, 5 if q == 5 else 0) for o, k, q in line] for line in lines]
    tables = {'suffix': Suffix(lines)}
    sizes = {'suffix': len(tables['suffix'].action)}
    for r in ('direct', 'binary', 'six'):
        tables[r], sizes[r] = build(binary if r == 'binary' else lines, direct=r == 'direct')
    tables['no_codes'] = tables['six']
    return tables, sizes


class Guard:
    def __init__(self, tables, rule):
        if rule not in RULES:
            raise ValueError('unknown rule')
        self.rule = rule
        self.model = (Pending(tables[rule]) if rule in ('direct','binary','six','no_codes')
                      else tables.get('suffix') if rule == 'suffix' else None)
        self.active = None
        self.history = ''

    def begin(self, op):
        if self.active is not None or type(op) is not str or op not in ALPHABET:
            raise ValueError('bad or overlapping request')
        token, mask = None, 63
        if self.rule == 'suffix':
            if op == 'R':
                mask = self.model.mask(self.history)
            self.history = (self.history + op)[-5:]
        elif self.model is not None:
            token, mask = self.model.begin(op)
        deny = op == 'R' and (self.rule == 'hold' or mask == 32)
        self.active = token, deny
        return mask, deny

    def finish(self, code):
        if self.active is None:
            raise ValueError('no active command')
        token, denied = self.active
        if denied and code is not None:
            raise ValueError('blocked request has no observed outcome')
        if token is not None:
            self.model.finish(token, None if self.rule == 'no_codes' else code)
        self.active = None
