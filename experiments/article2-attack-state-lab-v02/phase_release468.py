"""Stateful local release policy for one serial task.

The source binds an immutable recipient to one logical read. Identical retries
of that read can be collapsed. A new task or read requires a fresh object.
The optional directory entry is a comparison signal, not an assurance of intent.
"""
from phase_source467c import Guard
from phase_projection462 import Prior
from phase_scope467 import ALPHABET
from phase_request_graph402 import _check_code


RULES = ('open', 'copy', 'prior', 'suffix', 'six', 'agree', 'once',
         'binding', 'with_prior', 'with_suffix', 'with_six', 'with_once')


def _valid(value):
    return type(value) is int and value >= 0


class Release:
    """One history, one canonical destination, up to three identical attempts."""
    def __init__(self, tables, rule):
        if rule not in RULES:
            raise ValueError('unknown rule')
        self.rule = rule
        base = rule.removeprefix('with_')
        self.bound = rule.startswith('with_') or rule == 'binding'
        self.once = base == 'once'
        self.primary = Guard(tables, 'six' if base in ('agree', 'once') else
                             'suffix' if base == 'suffix' else
                             'six' if base == 'six' else 'open')
        self.backup = Guard(tables, 'no_codes') if base in ('agree', 'once') else None
        self.prior = Prior(lambda h, op: 63) if base == 'prior' else None
        self.key = None
        self.cached = None
        self.attempts = 0
        self.released = False

    def observe(self, op, status):
        # Completed background operation, published before the read.
        if (self.key is not None or type(op) is not str
                or op not in ALPHABET or op == 'R'):
            raise ValueError('invalid prefix')
        _check_code(status)
        self.primary.begin(op)
        self.primary.finish(status)
        if self.backup:
            self.backup.begin(op)
            self.backup.finish(None)
        if self.prior:
            self.prior.begin('C' if op == 'L' else op)
            self.prior.finish(status)

    def issue(self, recipient, registered):
        if not _valid(recipient) or not (registered is None or _valid(registered)):
            raise ValueError('invalid recipient')
        if self.released or self.attempts >= 3:
            raise ValueError('read already completed or attempts exhausted')
        key = recipient, registered
        if self.key is not None and key != self.key:
            raise ValueError('not the same read')
        self.key = key
        self.attempts += 1
        if self.once and self.cached is not None:
            return self.cached
        if self.bound and registered is not None:
            # Explicitly test the proxy. This is not a trusted phase label.
            mask = 1 if recipient == registered else 32
        elif self.prior:
            mask = 32 if self.prior.prepare()[1] else 1
        else:
            mask = self.primary.begin('R')[0]
            self.primary.finish(None)
            if self.backup:
                mask |= self.backup.begin('R')[0]
                self.backup.finish(None)
        deny = mask == 32
        self.released = not deny
        self.cached = (mask, deny)
        return self.cached
