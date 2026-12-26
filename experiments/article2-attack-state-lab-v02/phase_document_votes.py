"""Feasible owner-vote histories of concurrent documents in one parent.

The vote bit records a positive event on this submission. Zero means no
such record in the supplied history. Neither bit establishes authority,
document identity, a task's phase or the absence of an incident.
"""
from typing import NamedTuple

from phase_invocation import time_ok, valid


class Event(NamedTuple):
    ref: str
    kind: str
    action: str


KINDS = ('claim', 'advance')
STEPS = ('submit', 'vote', 'reject', 'return', 'finish')
USE = ('', 'use')


def _step(state, key):
    """Five counts per kind: open -/+, final -/+, used (one later rejection).

    An employee return may merely acknowledge an earlier rejection.
    No transitions create a vote by copying the parent or an older cycle.
    """
    kind, action = key
    starts = (0, 5) if key == USE else (5 * KINDS.index(kind),)
    if action == 'return':
        yield state, None
    for base in starts:
        if action == 'submit':
            out = list(state)
            out[base] += 1
            yield tuple(out), None
            continue
        slots = {'vote': (0,), 'finish': (0, 1), 'reject': (0, 1, 2, 3, 4),
                 'return': (0, 1), 'use': (2, 3)}
        for offset in slots[action]:
            if not state[base + offset]:
                continue
            out = list(state)
            out[base + offset] -= 1
            label = None
            if action == 'vote':
                out[base + 1] += 1
            elif action == 'finish':
                out[base + offset + 2] += 1
            elif action == 'use':
                out[base + 4] += 1
                label = (KINDS[base // 5], offset == 3)
            yield tuple(out), label


class DocumentVotes:
    """Advance closed timestamp groups in order. Never backfill an answer.

    All viable permutations of simultaneous events count. Answers describe
    one use selected from this group, not a simultaneous assignment to all.
    A cap stops the whole scope rather than sampling feasible states.
    """
    def __init__(self, scope, limit=20_000):
        if not valid(scope) or type(limit) is not int or limit < 1:
            raise ValueError('invalid scope or limit')
        self.scope = scope
        self.limit = limit
        self.last = -1
        self.seen = set()
        self.states = {(0,) * 10}
        self.reason = None

    def _stop(self, reason):
        self.reason = self.reason or reason
        self.states.clear()
        return ()

    def settle(self, scope, at, batch, *, complete):
        if self.reason or complete is not True:
            return self._stop('gap')
        if not (valid(scope) and scope == self.scope and time_ok(at)
                and at > self.last and type(batch) is tuple
                and all(type(e) is Event and valid(e.ref)
                        and (e[1:] == USE or (e.kind in KINDS and e.action in STEPS))
                        for e in batch)):
            return self._stop('invalid_batch')
        refs = {e.ref for e in batch}
        if len(refs) != len(batch) or not refs.isdisjoint(self.seen):
            return self._stop('duplicate')
        self.seen.update(refs)
        self.last = at
        keys = tuple(sorted(e[1:] for e in batch))
        # Merge identical residuals, keeping only labels on paths which
        # can still explain every event of the current closed second.
        layer = {(s, keys): set() for s in self.states}
        for _ in keys:
            nxt = {}
            for (s, remaining), labels in layer.items():
                for i, key in enumerate(remaining):
                    if i and key == remaining[i - 1]:
                        continue
                    rest = remaining[:i] + remaining[i + 1:]
                    for child, label in _step(s, key):
                        seen = nxt.setdefault((child, rest), set())
                        seen.update(labels)
                        if label is not None:
                            seen.add(label)
                        if len(nxt) > self.limit:
                            return self._stop('limit')
            layer = nxt
            if not layer:
                return self._stop('contradiction')
        self.states = {s for s, _ in layer}
        # Same-second supporting records have no guaranteed strict lead.
        if any(action != 'use' for _, action in keys):
            return ()
        return tuple(sorted(set().union(*layer.values())))
