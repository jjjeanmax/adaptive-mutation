"""Online receiver for two serial clients and anonymous service notices.

No calls to a service, task labels, complete matches or offline backtracking.
Times are integer nanoseconds on the same timeline as the previous receipt.
"""


class Echo:
    def __init__(self, model, *, timed=True, recover=False):
        if type(timed) is not bool or type(recover) is not bool:
            raise ValueError('boolean options expected')
        self.rows = model.rows
        self.timed, self.recover = timed, recover
        self.pool = {((0, None), (0, None))}
        self.last = [0, 0]
        self.clock = -1
        self.failed = False

    def _time(self, t):
        if self.failed or type(t) is not int or t <= self.clock:
            raise ValueError('unusable trace or unordered time')
        self.failed = True  # Never reuse a partially consumed trace.
        self.clock = t

    def _accept(self, pool):
        if not pool:
            raise ValueError('incompatible telemetry')
        self.pool = pool
        self.failed = False

    def notice(self, t, latest, op, status):
        """Return the union before the owner is known, without the outcome."""
        self._time(t)
        if (type(latest) is not int or latest > t or type(op) is not str
                or op not in self.rows[0] or type(status) is not int):
            raise ValueError('invalid notice')
        candidates = []
        prior = 0
        for pair in self.pool:
            for i, (state, pending) in enumerate(pair):
                if pending is None and (not self.timed or self.last[i] <= latest + 1000):
                    candidates.append((pair, i))
                    prior |= self.rows[state][op][0]
        pending = (t, latest, op, status, prior)
        pool = set()
        for pair, i in candidates:
            nxt = list(pair)
            nxt[i] = pair[i][0], pending
            pool.add(tuple(nxt))
        self._accept(pool)
        return prior

    def receipt(self, t, i, duration, status, *, erase_history=False):
        """A missing client code cannot constrain which notice was its own.

        When recovering, retain the server status individually for EACH
        feasible history, for use only in subsequent estimates.
        """
        self._time(t)
        if (type(i) is not int or i not in (0, 1)
                or type(duration) is not int or duration < 0
                or (status is not None and type(status) is not int)
                or type(erase_history) is not bool):
            raise ValueError('invalid receipt')
        pool, matches = set(), set()
        union, estimate = 0, 0
        for pair in self.pool:
            state, pending = pair[i]
            if pending is None:
                continue
            r, u, op, observed, prior = pending
            if (status is not None and status != observed
                    or self.timed and r - u > duration + 1000):
                continue
            matches.add(r)
            mask, links = self.rows[state][op]
            union |= prior
            estimate |= mask
            k = observed if self.recover else (None if erase_history else status)
            nxt = list(pair)
            nxt[i] = links.get(k, 0), None
            pool.add(tuple(nxt))
        self._accept(pool)
        self.last[i] = t
        return estimate, union, len(matches)

    def finish(self):
        if self.failed or any(p is not None for pair in self.pool for _, p in pair):
            raise ValueError('incomplete stream')
        self.failed = True
