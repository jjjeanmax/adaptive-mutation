"""Loss recovery for joint predictions by exact per-lane projection.

Complete registration pairs and upstream serials are required (see Stream).
Only client completions can be missing. Answers are marginal masks. This
representation cannot support a conjunction of forecasts on both lanes.
"""
from functools import lru_cache

from phase_continuation451 import MASKS, History, Pending
from phase_request_graph402 import ALL, _check_op

JOINT = MASKS.index('joint')
EMPTY = frozenset({(None, None)})


def _key(h):
    # coarse never contributes to joint or the four fields below.
    return h.short, h.h, h.kinds, h.typed


def _restore(rule, key):
    h = History(rule)
    h.short, h.h, h.kinds, h.typed = key
    return h


@lru_cache(maxsize=16384)
def _advance(key, kinds, code):
    h = _restore(None, key)
    h.finish((len(kinds)>1, kinds), code)
    return _key(h)


def _merge(groups, pending, pair):
    if pending not in groups:
        groups[pending] = pair
    else:
        a, b = groups[pending]
        groups[pending] = a | pair[0], b | pair[1]


class Factor:
    """Preserve each full set of possible assignments as a single group key."""

    def __init__(self, rule, *, recover=False, limit=128):
        if (type(recover) is not bool or type(limit) is not int
                or not 1 <= limit <= 4096):
            raise ValueError('invalid mode or limit')
        self.rule, self.recover, self.limit = rule, recover, limit

        @lru_cache(maxsize=8192)
        def mask(key, op):
            return _restore(rule, key).issue(op)[JOINT]
        self._mask = mask
        self.reset(0, confirmed_idle=True)

    def _stop(self):
        self._groups = {}
        self.size = 0
        return False

    def reset(self, serial, *, confirmed_idle):
        self._stop()
        if confirmed_idle is not True or type(serial) is not int or serial < 0:
            raise ValueError('new empty cycle required')
        one = frozenset({_key(History(self.rule))})
        self._groups = {EMPTY: (one, one)}
        self._next, self._reg, self._op = serial, 0, None
        self.size = self.peak = 1
        self.lost = self.overflow = 0

    @property
    def idle(self):
        return self._op is None and self._groups.keys() == {EMPTY}

    def _accept(self, groups):
        if not groups:
            return self._stop()
        width = max(sum(len(v[i]) for v in groups.values()) for i in (0, 1))
        if width > self.limit:
            self.overflow += 1
            return self._stop()
        self._groups, self.size = groups, width
        self.peak = max(self.peak, width)
        self._next += 1
        return True

    def _complete(self, known):
        groups = {}
        for pending, pair in self._groups.items():
            options = ((known,) if known is not None else
                       {(i, slot[2]) for assignment in pending
                        for i, slot in enumerate(assignment) if slot is not None})
            for lane, code in options:
                p = Pending()
                p.states = pending
                try:
                    _, kinds = p.finish(lane, code)
                except ValueError:
                    continue
                updated = list(pair)
                updated[lane] = frozenset(_advance(h, kinds, code) for h in pair[lane])
                _merge(groups, frozenset(p.states), tuple(updated))
        return self._accept(groups)

    def _ready(self, serial):
        if (not self.size or self._op is not None or type(serial) is not int
                or not self._next <= serial <= self._next + 2
                or (serial != self._next and not self.recover)):
            return self._stop()
        while self._next != serial:
            self.lost += 1
            if not self._complete(None):
                return False
        return True

    def issue(self, serial, op):
        if not self._ready(serial):
            return ALL, ALL
        try:
            _check_op(op)
        except ValueError:
            self._stop()
            return ALL, ALL
        out = [0, 0]
        live = {}
        for pending, pair in self._groups.items():
            for i in (0, 1):
                if any(a[i] is None for a in pending):
                    live[pending] = pair
                    for key in pair[i]:
                        out[i] |= self._mask(key, op)
                        if out[i] == ALL:
                            break
        if not self._accept(live):
            return ALL, ALL
        self._op = op
        return tuple(out)

    def observe(self, serial, code):
        if (not self.size or self._op is None or
                type(serial) is not int or serial != self._next):
            return self._stop()
        groups = {}
        for pending, pair in self._groups.items():
            p = Pending()
            p.serial, p.states = self._reg, pending
            try:
                p.append(self._op, code)
            except ValueError:
                continue
            _merge(groups, frozenset(p.states), pair)
        self._op = None
        self._reg += 1
        return self._accept(groups)

    def finish(self, serial, lane, code):
        return self._ready(serial) and self._complete((lane, code))
