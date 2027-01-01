"""Passive per-project correlation of launches to prior one-use registrations.

No run link, status, phase, or future registration is an input. Tied start
seconds must be reported as a batch. Two greedy orders are diagnostics,
not an exhaustive representation of all possible schedules.
"""
from collections import defaultdict
from typing import NamedTuple


class Registration(NamedTuple):
    opened: int
    session: int
    task: int


class Match(NamedTuple):
    session: int | None
    task: int | None


EMPTY = Match(None, None)
METHODS = ('last', 'fifo', 'lifo', 'agree', 'single')


def common(rows):
    if not rows:
        return EMPTY
    task = rows[0].task
    if any(v.task != task for v in rows):
        return EMPTY
    return Match(rows[0].session if len(rows) == 1 else None, task)


class Queue:
    """One project, one registration per session. Caller enforces uniqueness.

    Mark a whole tie group ambiguous if an earlier batch partially consumed
    it. Since only its size changes, no arbitrary tie order reaches a user.
    """
    def __init__(self):
        self.prior = {}
        self.remaining = [dict(), dict()]
        self.watermark = -1

    def batch(self, start, arrivals, size=1):
        if (type(start) is not int or start <= self.watermark or
                type(size) is not int or size < 1):
            raise ValueError('require increasing seconds and positive batch size')
        additions = defaultdict(list)
        for v in arrivals:
            if (type(v) is not Registration or any(type(x) is not int or x < 0 for x in v)
                    or v.opened >= start):
                raise ValueError('expect prior registrations only')
            if v.opened >= start-60:
                additions[v.opened].append(v)
        self.watermark = start
        # A partial tie can only arise for an old second, before the next
        # batch. Newly disclosed registrations may fall into such a tie.
        for key in list(self.prior):
            if key < start-60:
                del self.prior[key]
                for bank in self.remaining:
                    bank.pop(key, None)
        for key, items in additions.items():
            self.prior.setdefault(key, []).extend(items)
            for bank in self.remaining:
                possible, n = bank.get(key, ([], 0))
                bank[key] = possible + items, n + len(items)

        last = common(self.prior[max(self.prior)]) if self.prior else EMPTY
        single = common([x for items in self.prior.values() for x in items])
        first = self._consume(self.remaining[0], size, min)
        recent = self._consume(self.remaining[1], size, max)
        agreed = Match(first.session if first.session == recent.session else None,
                       first.task if first.task == recent.task else None)
        return last, first, recent, agreed, single

    @staticmethod
    def _consume(bank, size, order):
        pool = []
        while size > 0 and bank:
            key = order(bank)
            possible, count = bank[key]
            pool.extend(possible)
            if count > size:
                bank[key] = possible, count-size
                size = 0
            else:
                size -= count
                del bank[key]
        return EMPTY if size else common(pool)
