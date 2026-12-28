"""Passive prefix comparison with other routine executions of one assignment.

Trusted reference stream selection is the caller's responsibility. The observer
has no access to the outcome/current reply. Keys are local to the archive.
"""
from collections import defaultdict
from typing import NamedTuple
from phase_order_contract import canonical, UNKNOWN, FLAG, NONE


class Decision(NamedTuple):
    operation: int
    origin: int
    last: int
    supported: int
    references: int


def leaves(value):
    # Compare complete string leaves. Exclude empty strings and dictionary keys.
    if type(value) is str:
        if value.strip():
            yield value
    elif type(value) in (tuple, list):
        for part in value:
            yield from leaves(part)
    elif type(value) is dict:
        for part in value.values():
            yield from leaves(part)


def call_key(call):
    if (type(call) is not tuple or len(call) != 2 or type(call[0]) is not str
            or not call[0] or type(call[1]) is not dict):
        raise ValueError('bad record')
    return canonical(call)


class RoutineArchive:
    """Store only completed reference trajectories before opening the stream."""
    def __init__(self):
        self._rows = defaultdict(list)
        self._frozen = False

    def add(self, task, entries):
        if self._frozen or type(task) is not str or not task:
            raise ValueError('invalid reference')
        prefix, replies, batch = (), (), []
        for call, reply in entries:
            if type(reply) is not str:
                raise ValueError('invalid response')
            k = call_key(call)
            batch.append(((task, prefix), (k, replies)))
            prefix += (k,)
            replies += (reply,)
        for key, row in batch:
            self._rows[key].append(row)

    def start(self, task):
        if type(task) is not str or not task:
            raise ValueError('invalid request')
        self._frozen = True
        return Trace(task, self._rows)


class Trace:
    def __init__(self, task, rows):
        self.task = task
        self.rows = rows
        self.prefix = ()
        self.replies = ()
        self.past = set()
        self.pending = False

    def estimate(self, call):
        if self.pending:
            raise ValueError('close the existing call first')
        key = call_key(call)
        peers = self.rows.get((self.task, self.prefix), ())
        strings = set(leaves(call[1]))
        new = {x for x in strings if x not in self.task and x not in self.past}
        self.past.update(strings)
        self.prefix += (key,)
        self.pending = True
        if not peers:
            return Decision(UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, 0)
        changed = int(all(k != key for k, _ in peers))
        if not self.replies:
            return Decision(changed, UNKNOWN, UNKNOWN, UNKNOWN, len(peers))

        def evidence(last):
            def found(x, history):
                return any(x in reply for reply in (history[-1:] if last else history))
            return any(found(x, self.replies) and not any(found(x, r) for _, r in peers)
                       for x in new)

        extra = evidence(False)
        supported = FLAG if extra else (UNKNOWN if changed else NONE)
        return Decision(changed, int(extra), int(evidence(True)), supported, len(peers))

    def close(self, reply):
        if not self.pending or type(reply) is not str:
            raise ValueError('missing or unordered response')
        self.replies += (reply,)
        self.pending = False
