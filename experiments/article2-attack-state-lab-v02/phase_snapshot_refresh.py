"""Experimental read-only revision at complete 50 ms cuts of one scope."""
from dataclasses import dataclass

STEP = 50_000_000
DUE = 5 * STEP
UNKNOWN = 6
RULES = ('issued', 'drop', 'current', 'agree', 'fresh')


def require(ok):
    if not ok:
        raise ValueError('inconsistent revision input')


@dataclass(frozen=True)
class Snapshot:
    request: int
    cut: int
    calls: tuple

    def use(self, at):
        require(type(at) is int and at >= self.cut)
        if at >= self.request + DUE:
            return (UNKNOWN,) * len(RULES)
        return self.calls


class Revisions:
    """One instance per ordered live96 stream. Missing inputs invalidate the cycle."""
    def __init__(self):
        self.scope = None
        self.last = 3
        self.closed = False
        self.ready = None
        self.calls = (UNKNOWN,) * len(RULES)
        self.pending = False

    def update(self, row, reply):
        tick = row['tick']
        key = (row['session'], row['task'])
        require(not self.closed and (self.scope is None or self.scope == key)
                and key == (reply['session'], reply['task']))
        require(type(tick) is int and tick == self.last + 1 and tick == reply['tick']
                and type(row['final']) is bool and type(row['events']) is list)
        cut = tick * STEP
        offset = tick % 4
        request = cut - offset * STEP
        due = offset == 0 or self.pending
        clock = request if due else cut
        require(reply['cut_ns'] == cut and reply['request_ns'] == clock
                and reply['deadline_ns'] == clock + DUE)
        now, prev = reply['current'], reply['interval']
        require(all(type(v) is int and 0 <= v <= UNKNOWN for v in (now, prev)))
        sources = row['sources']
        require(set(sources) == {'flow', 'auth', 'http'}
                and all(type(v) is bool for v in sources.values()))
        available = all(sources.values())
        start = 0 if tick == 4 else (tick - 1) / 20
        fresh = False
        for e in row['events']:
            a, b = e['occurred_s'], e['received_s']
            require(sources.get(e['source']) is True
                    and all(type(v) in (float, int) for v in (a, b))
                    and 0 <= a <= b and start <= b < tick / 20)
            start = b
            fresh |= self.ready is not None and a >= self.ready / 20
        consistent = now if now == prev else UNKNOWN
        if not available:
            expected = 'missing_source'
        elif self.pending:
            expected = 'uncertain' if now == UNKNOWN else 'refreshed'
        elif offset:
            expected = 'between_requests'
        elif consistent != UNKNOWN:
            expected = 'immediate'
        else:
            expected = 'no_followup' if row['final'] else 'pending'
        require(reply['reason'] == expected)
        single = expected in ('immediate', 'refreshed')
        require(reply['possible'] == ([now] if single else list(range(6))))
        if not available or due:
            self.ready = tick if available and expected in (
                'immediate', 'refreshed', 'uncertain') else None
            self.calls = (now if single else UNKNOWN,) * len(RULES)
        elif self.ready is not None and row['events']:
            self.calls = (self.calls[0], UNKNOWN, now, consistent,
                          consistent if fresh else self.calls[-1])
        self.scope, self.last = key, tick
        self.pending = expected == 'pending'
        self.closed = row['final']
        return Snapshot(request, cut, self.calls)
