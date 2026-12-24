"""Streaming features keyed by an externally verified observation scope.

No raw URLs, host identities, episode counters or job descriptions are used.
A scope can be one verified task or an explicit aggregate. Never infer task
membership from similar events, a shared principal, or the predicted class.
"""
from collections import Counter, deque
from math import isfinite

# Coarse, fixed bins. No exact response signatures or fitted test vocabularies.
HTTP = tuple((method, status, size) for method in ('GET', 'POST', 'other')
             for status in ('ok', 'denied', 'other') for size in range(5))
SYMBOLS = HTTP + (('auth', True), ('auth', False)) + tuple(('flow', i) for i in range(5))
INDEX = {x: j for j, x in enumerate(SYMBOLS)}
COUNTS = ('http', 'get', 'post', 'denied', 'http_other', 'auth', 'failure', 'flow')
MIX = tuple('share_' + str(j) for j in range(len(SYMBOLS))) + (
    'http_fraction', 'auth_fraction', 'flow_fraction', 'failure_per_auth',
    'denied_per_http', 'post_per_http', 'repeat_fraction', 'max_share')
FEATURES = tuple(span + name for span in ('current_', 'history_', 'tail_') for name in MIX)


def _bucket(size):
    if type(size) is not int or size < 0:
        raise ValueError("invalid byte count")
    return sum(size >= n for n in (32, 64, 256, 1024))


def _time(v):
    if type(v) not in (int, float) or not isfinite(v) or v < 0:
        raise ValueError("invalid time")
    return v


def observe(event):
    """Project a received record to a timestamp and an anonymous symbol."""
    t = _time(event['received_s'])
    if _time(event['occurred_s']) > t:
        raise ValueError('inverted clocks')
    source = event['source']
    if source == 'http':
        m, s = event['method'], event['status']
        if type(s) is not int or not 100 <= s < 600 or not isinstance(m, str):
            raise ValueError('invalid HTTP response')
        symbol = (m if m in ('GET', 'POST') else 'other',
                  'ok' if 200 <= s < 300 else 'denied' if s in (401, 403) else 'other',
                  _bucket(event['bytes']))
    elif source == 'flow':
        symbol = ('flow', _bucket(event['bytes']))
    elif source == 'auth' and type(event['success']) is bool:
        symbol = ('auth', event['success'])
    else:
        raise ValueError('unrecognized source or record')
    return t, INDEX[symbol]


def _aggregate(ids):
    n = max(1, len(ids))
    hist = Counter(ids)
    count = [0] * len(COUNTS)
    for i, size in hist.items():
        key = SYMBOLS[i]
        if key[0] == 'auth':
            count[5] += size
            count[6] += size * (not key[1])
        elif key[0] == 'flow':
            count[7] += size
        else:
            count[0] += size
            count[1] += size * (key[0] == 'GET')
            count[2] += size * (key[0] == 'POST')
            count[3] += size * (key[1] == 'denied')
            count[4] += size * (key[1] == 'other')
    http, _, post, denied, _, auth, failure, flow = count
    repeats = sum(a == b for a, b in zip(ids, ids[1:]))
    mix = [hist[j] / n for j in range(len(SYMBOLS))]
    mix.extend((http/n, auth/n, flow/n, failure/max(auth, 1),
                denied/max(http, 1), post/max(http, 1),
                repeats/max(1, len(ids)-1), max(hist.values(), default=0)/n))
    return count, mix


class ObservationStream:
    """One bounded history per task. Consume event times in receipt order."""
    def __init__(self):
        self._queues = {}

    def close(self, scope):
        self._queues.pop(scope, None)

    def cut(self, scope, end, samples):
        if not (isinstance(scope, tuple) and len(scope) == 2 and
                all(type(s) is str and s.strip() for s in scope)):
            raise ValueError('provide the observation session and task or aggregate key')
        end = _time(end)
        previous, history = self._queues.get(scope, (0., deque()))
        if abs(end - previous - .2) > 1e-8:
            raise ValueError('one explicit 200 ms window at a time')
        current = list(samples)
        last = previous
        for t, j in current:
            if not last <= _time(t) < end or type(j) is not int or j not in range(len(SYMBOLS)):
                raise ValueError('unavailable or unordered event')
            last = t
        while history and history[0][0] < round(end - .6, 10):
            history.popleft()
        counts, mix = _aggregate([j for _, j in current])
        _, prior = _aggregate([j for _, j in history])
        _, tail = _aggregate([j for t, j in current if t >= round(end - .1, 10)])
        history.extend(current)
        self._queues[scope] = end, history
        return dict(zip(COUNTS, counts)), dict(zip(FEATURES, mix + prior + tail)), bool(current)
