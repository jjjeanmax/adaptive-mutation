"""Online, passive estimation for two serial clients with ambiguous HTTP ownership.

A local profile is learned from *agreed* completed calls, never from guesses.
All past assignments that still fit remain eligible, even if not selected.
Full ordered observations, one time base and one response per request required.
Discard this instance on inconsistent input, missing events or a new session.
No intervention, intent or authority is inferred from a lane identifier.
"""
from collections import Counter
from typing import NamedTuple

from phase_joint_paths406 import Joint, _replace, m


class Forecast(NamedTuple):
    joint: tuple
    local: tuple
    guarded: tuple
    probability0: float
    support: tuple


class Profile:
    """Back off from the last two completed symbols to a uniform prior."""

    def __init__(self):
        self.past = ()
        self.totals = Counter()
        self.freq = Counter()

    def finish(self, options):
        # The operation may be stable but the code ambiguous. Do not feed a
        # guessed success into a future conditioning context.
        if not options:
            raise ValueError('no supported return')
        kinds = {col for col, _ in options}
        if len(kinds) != 1:
            self.past = ()
            return False
        col, = kinds
        for depth in range(len(self.past)+1):
            key = self.past[:depth]
            self.totals[key] += 1
            self.freq[key, col] += 1
        flags = {None if code is None else code == 200 for _, code in options}
        flag = next(iter(flags)) if len(flags) == 1 else None
        self.past = ((col, flag),) + self.past[:1]
        return True

    def predictive(self, col):
        # An integer pair keeps exact ties at the odds threshold.
        n = 2*self.freq[(), col] + 1
        d = 2*self.totals[()] + len(m.OPS)
        for depth in range(1, len(self.past)+1):
            key = self.past[:depth]
            n, d = n + d*self.freq[key, col], d*(self.totals[key]+1)
        return n, d


def forecast(joint, support, left, right):
    """The score uses all possible lines. The hard choice refines ties only."""
    a, b = left
    c, d = right
    x = a*d if support[0] else 0
    y = c*b if support[1] else 0
    if not (x+y):
        raise ValueError('no viable assignment')
    local = guarded = joint
    if all(joint) and max(x, y) > 19*min(x, y):
        local = (joint[0], 0) if x > y else (0, joint[1])
        if not (local[0] | local[1]) & 1:
            guarded = local
    return Forecast(joint, local, guarded, x/(x+y), support)


def _ns(x):
    if type(x) is not int or x < 0:
        raise ValueError('nonnegative integer timestamps or intervals required')
    return x


def _check(code):
    if code is not None and (type(code) is not int or not 100 <= code < 600):
        raise ValueError('only completed HTTP calls, never a transport error')


class Completion(Joint):
    """Like 406, with the time evidence held in the outstanding request.

    In timed mode, observe() receives the server measurement AFTER the
    estimate. returned() receives the client's measurement after that.
    Use integer nanoseconds with timestamps floored and interval lower bounds
    floored. The caller specifies a nonnegative error margin per inequality.
    """

    def __init__(self, kernel, *, timed, slack_ns=1000, limit=16384):
        if type(timed) is not bool:
            raise ValueError('choose the visibility of elapsed times')
        super().__init__(kernel, limit)
        self.timed = timed
        self.slack = _ns(slack_ns)
        self.prev = [0, 0]
        self.profiles = Profile(), Profile()
        self.unresolved = 0

    def issue_at(self, t, method, op):
        _, paths, _, _, _, joint = super().issue_at(t, method, op)
        col = self.proposals[0]
        return forecast(joint, paths, *(p.predictive(col) for p in self.profiles))

    def observe(self, status, *, occurred=None, elapsed=None):
        if self.proposals is None:
            raise ValueError('missing issue')
        _check(status)
        if self.timed:
            h, u = _ns(occurred), _ns(elapsed)
            if h > self.clock:
                raise ValueError('future measurement')
            minimum = u + self.clock - h
        elif occurred is not None or elapsed is not None:
            raise ValueError('unexpected measurement')
        else:
            minimum = None
        col, proposals = self.proposals
        result = {}
        for pair, busy, lane, cost in proposals:
            if self.timed and self.prev[lane]+u > h+self.slack:
                continue
            key = pair, _replace(busy, lane, (col, status, minimum))
            if cost < result.get(key, cost + 1):
                result[key] = cost
        self._store(result)
        self.proposals = None

    def returned(self, t, lane, status, *, elapsed=None):
        if type(lane) is not int or lane not in (0, 1):
            raise ValueError('invalid anonymous line')
        _check(status)
        self._time(t)
        if self.timed:
            if self.prev[lane]+_ns(elapsed) > t+self.slack:
                raise ValueError('return before completion')
        elif elapsed is not None:
            raise ValueError('unexpected measurement')
        result = {}
        options = set()
        for (pair, busy), cost in self.paths.items():
            if busy[lane] is None:
                continue
            col, server, minimum = busy[lane]
            if server is not None and status is not None and status != server:
                continue
            if self.timed and minimum > elapsed+self.slack:
                continue
            code = server if server is not None else status
            options.add((col, code))
            states = self.kernel.advance(pair[lane], col, code)
            key = _replace(pair, lane, states), _replace(busy, lane, None)
            if cost < result.get(key, cost + 1):
                result[key] = cost
        self._store(result)
        self.prev[lane] = t
        self.unresolved += not self.profiles[lane].finish(options)
