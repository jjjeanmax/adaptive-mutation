"""Passive per-scope projection by group rank, independent of byte counts."""
from collections import Counter
import math

from phase_order import _code, _groups, _time


def _word(group):
    # The rightmost group can be incomplete. Never wait for its next event.
    codes = [str(j) for _, j in group]
    padded = ['^', *codes, '$']
    bag = Counter()
    for i, j in enumerate(codes, 1):
        bag['u'+j] += 1
        bag['l'+padded[i-1]+'.'+j] += 1
        bag['r'+j+'.'+padded[i+1]] += 1
        bag['t'+'.'.join(padded[i-1:i+2])] += 1
    if len(codes) <= 12:
        bag['g'+'.'.join(codes)] = 1
    bag['n'+str(min(len(codes), 12))] = 1
    return bag


def projection(history, depth, gap):
    """Use a rank-decayed bag plus a separate channel for the most recent group."""
    groups = _groups(history, gap)[-depth:]
    weights = [math.exp(-2*i/depth) for i in range(len(groups))]
    scale = sum(weights)
    x = Counter()
    for i, group in enumerate(reversed(groups)):
        for term, n in _word(group).items():
            if i == 0:
                x['last_'+term] = math.log1p(n)
            x['mean_'+term] += (weights[i]/scale)*math.log1p(n)
    return dict(x)


class RankedStream:
    """One explicit, independently assigned (session, task) scope per stream."""
    def __init__(self, *, depth, gap):
        if type(depth) is not int or depth not in (3, 5, 8) or _time(gap) not in (.01, .02):
            raise ValueError('unsupported group setting')
        self.depth, self.gap = depth, gap
        self.scopes = {}

    def close(self, scope):
        self.scopes.pop(scope, None)

    def cut(self, scope, end, events, sources):
        if not (isinstance(scope, tuple) and len(scope) == 2 and
                all(type(s) is str and s.strip() for s in scope)):
            raise ValueError('expected (session, task) pair')
        if not (type(sources) is dict and set(sources) == {'http', 'flow', 'auth'} and
                all(type(ok) is bool for ok in sources.values())):
            raise ValueError('one explicit status per source')
        prev, history, rebuild = self.scopes.get(scope, (0., [], 0))
        if abs(_time(end)-prev-.2) > 1.e-8:
            raise ValueError('missing cut or clock reset')
        if not all(sources.values()):
            self.scopes[scope] = end, [], 4
            return {}, 'missing_source'
        current = []
        last = prev
        for t, j in events:
            if not last <= _time(t) < end:
                raise ValueError('late or future event')
            current.append((t, _code(j, False)))
            last = t
        window = [(t, j) for t, j in history if t >= round(end-.8, 10)] + current
        self.scopes[scope] = end, window, max(0, rebuild-1)
        if rebuild:
            return {}, 'recovering'
        return projection(window, self.depth, self.gap), ('observed' if current else 'empty_window')
