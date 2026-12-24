"""Online sequence summaries from anonymous symbols. No schedule or stage inputs."""
from collections import Counter
import math
from numbers import Real
from phase_observations import SYMBOLS, INDEX, observe


def _time(v):
    if isinstance(v, bool) or not isinstance(v, Real) or not math.isfinite(v) or v < 0:
        raise ValueError('invalid timestamp')
    return v


def _code(j, sizes):
    if type(j) is not int or j not in range(len(SYMBOLS)):
        raise ValueError('invalid symbol')
    symbol = SYMBOLS[j]
    return j if sizes or symbol[0] == 'auth' else INDEX[symbol[:-1] + (0,)]


def _groups(events, gap):
    out = []
    for t, j in events:
        if not out or t - out[-1][-1][0] > gap:
            out.append([])
        out[-1].append((t, j))
    return out


def _project(events, end, gap, span, ordered):
    """Short time groups, immediate context and recency at a fixed clock cut."""
    bag = Counter()
    groups = _groups(events, gap)
    for group in groups:
        codes = [str(x[1]) for x in group]
        if not ordered:
            codes.sort()
        word = '.'.join(codes)
        # Do not backfill a group with future events. Only its prefix has arrived.
        for i, (t, _) in enumerate(group):
            delay = end - t
            if delay > span:
                continue
            weight = math.exp(-delay / (span / 2))
            left = codes[i - 1] if i else '^'
            right = codes[i + 1] if i+1 < len(codes) else '$'
            key = codes[i]
            for token in ('u'+key, 'l'+left+'.'+key, 'r'+key+'.'+right,
                          't'+left+'.'+key+'.'+right):
                bag[token] += weight
        age = end - group[-1][0]
        if age <= span:
            # Very long groups are still summarized via local contexts.
            if len(codes) <= 12:
                bag['g'+word] += math.exp(-age/(span/2))
            bag['n'+str(min(len(group), 12))] += math.exp(-age/(span/2))
    # Bin into fixed time intervals without exposing the position in the run.
    output = {k: math.log1p(v) for k, v in bag.items()}
    for key in ('new', 'past'):
        start, stop = ((0., .1) if key == 'new' else (.1, .2))
        part = [(t, j) for t, j in events if start < round(end-t, 10) <= stop]
        counts = Counter(j for _, j in part)
        output.update({key+str(j): n/len(part) for j, n in counts.items()})
    return output


class SequenceStream:
    """One stream per observed task. No carry between scopes or missing sources."""
    def __init__(self, *, gap=.020, span=.4, ordered=True, sizes=True):
        if not (.0 < _time(gap) <= .1 and .2 <= _time(span) <= 1.
                and type(ordered) is bool and type(sizes) is bool):
            raise ValueError('invalid configuration')
        self.config = dict(gap=gap, span=span, ordered=ordered)
        self.sizes = sizes
        self.scopes = {}

    def close(self, scope):
        self.scopes.pop(scope, None)

    def cut(self, scope, end, events, sources):
        if not (isinstance(scope, tuple) and len(scope) == 2 and
                all(type(s) is str and s.strip() for s in scope)):
            raise ValueError('expected (session, task) pair')
        if not (type(sources) is dict and set(sources) == {'http', 'flow', 'auth'}
                and all(type(flag) is bool for flag in sources.values())):
            raise ValueError('one explicit status per source')
        prev, memory, rebuild = self.scopes.get(scope, (0., [], 0))
        if abs(_time(end)-prev-.2) > 1e-8:
            raise ValueError('missing cut or clock reset')
        span = self.config['span']
        if not all(sources.values()):
            self.scopes[scope] = end, [], math.ceil(span/.2-1e-9)
            return {}, 'missing_source'
        current = []
        last = prev
        for t, j in events:
            if not last <= _time(t) < end:
                raise ValueError('late or future event')
            current.append((t, _code(j, self.sizes)))
            last = t
        # Keep a 200 ms pre-roll for group context at the left boundary.
        sequence = [(t, j) for t, j in memory if t >= round(end-span-.2, 10)] + current
        self.scopes[scope] = end, sequence, max(0, rebuild-1)
        if rebuild:
            return {}, 'recovering'
        return (_project(sequence, end, **self.config),
                'observed' if current else 'empty_window')
