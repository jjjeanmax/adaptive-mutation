"""Passive change-point hypotheses over a short sequence of phase sets.

An alert asserts a direction only within the model of zero or one switch
and at most b incompatible groups. Classifier errors need not obey b.
A task-scoped, ordered, authenticated upstream supplies the masks and
attests lineage on close. Results never authorize or execute an action.
"""
from functools import lru_cache
from typing import NamedTuple

from phase_request_history import ALL, key
from phase_request_series import Link


WIDTH = 6
RULES = ('adjacent', 'twice', 'exact', 'tolerant')


class Cut(NamedTuple):
    old: int       # singleton masks
    new: int
    left: int      # indices in the window, exclusive
    right: int     # inclusive


class Signal(NamedTuple):
    start: int     # time of the first observation in the window
    left: int
    right: int
    old: int
    new: int
    fresh: bool


class Estimate(NamedTuple):
    raw: int = ALL
    phases: int = ALL
    conflict: bool = False
    signals: tuple = (None,) * len(RULES)


def supports(values):
    """Prefix survivors at cost <=0 and <=1, respectively."""
    clean = tolerant = ALL
    for mask in values:
        clean, tolerant = clean & mask, (tolerant & mask) | clean
        yield clean, tolerant


def _change(values, errors):
    head = tuple(supports(values))
    if head[-1][errors]:
        return None  # At least one constant phase is still possible.
    tail = tuple(supports(reversed(values)))
    chosen = None
    for i, (prefix, suffix) in enumerate(zip(head[:-1], tail[-2::-1], strict=True)):
        for spent in range(errors + 1):
            old, new = prefix[spent], suffix[errors-spent]
            if not old or not new:
                continue
            # A shared bit would have survived the constant test above.
            if old.bit_count() != 1 or new.bit_count() != 1:
                return None
            if chosen is None:
                chosen = Cut(old, new, i, i+1)
            elif (old, new) != chosen[:2]:
                return None
            else:
                chosen = chosen._replace(right=i+1)
    return chosen


def _adjacent(values, repeat):
    n = len(values)
    if n < repeat*2:
        return None
    x, y = values[-2*repeat], values[-1]
    if (x != y and x.bit_count() == y.bit_count() == 1
            and values[-2*repeat:] == (x,)*repeat + (y,)*repeat):
        return Cut(x, y, n-repeat-1, n-repeat)
    return None


@lru_cache(maxsize=4096, typed=True)
def _infer(values):
    return (_adjacent(values, 1), _adjacent(values, 2),
            _change(values, 0), _change(values, 1))


def infer(values):
    if (type(values) is not tuple or not 1 <= len(values) <= WIDTH or
            not all(type(v) is int and 1 <= v <= ALL for v in values)):
        raise ValueError('invalid phase window')
    return _infer(values)


EMPTY = (None,) * len(RULES)


def evaluate(history, previous, tick, mask):
    times, values = zip(*(*history, (tick, mask)), strict=True)
    cuts = infer(values)
    signals = []
    for k, cut in enumerate(cuts):
        if cut is None:
            signals.append(None)
            continue
        start = times[-2*(k+1)] if k < 2 else times[0]
        signals.append(Signal(start, times[cut.left], times[cut.right],
                              cut.old, cut.new, previous[k] != cut[:2]))
    change = cuts[-1]
    conflict = change is not None and not mask & change.new
    current = mask if conflict or change is None else change.new
    return Estimate(mask, current, conflict, tuple(signals))


class ChangeObserver:
    """One serialized owner per registered (session, task, version).

    Push only complete groups. When the trust contract fails, all subsequent
    results are unknown until a fresh, independently verified task version.
    No unconfirmed links or concurrent observations contribute to a forecast.
    """

    def __init__(self):
        self.last = -1
        self.valid = True
        self.pending = None
        self.state = {}
        self.seen = set()
        self.closed = set()

    def stop(self):
        self.valid = False
        self.pending = None
        self.state.clear()
        return False

    def begin(self, tick, names, masks, *, complete):
        try:
            if (not self.valid or complete is not True or self.pending is not None
                    or type(tick) is not int or tick <= self.last
                    or type(names) is not tuple or type(masks) is not bytes
                    or not 1 <= len(names) == len(masks) <= 4096
                    or len(self.seen) + len(names) > 65536):
                raise ValueError('bad group')
            pending = {}
            answers = []
            for item, mask in zip(names, masks, strict=True):
                if type(item) is not tuple or len(item) != 2 or not all(map(key, item)):
                    raise ValueError('bad row')
                request, before = item
                if request in pending or request in self.seen or before in self.closed:
                    raise ValueError('retired or duplicate')
                history, previous = self.state.get(before, ((), EMPTY))
                result = evaluate(history, previous, tick, mask)
                pending[request] = (before, result)
                answers.append(result)
            self.last, self.pending = tick, pending
            self.seen.update(pending)
            return tuple(answers)
        except ValueError:
            self.stop()
            return (Estimate(),) * (len(names) if type(names) is tuple else 1)

    def close(self, links, *, verified):
        if (not self.valid or verified is not True or self.pending is None
                or type(links) is not tuple or len(links) != len(self.pending)):
            return self.stop()
        groups, moves, children = {}, {}, set()
        for link in links:
            if (type(link) is not Link or not key(link.request) or not key(link.after)
                    or link.request not in self.pending or link.after in self.closed):
                return self.stop()
            old, result = self.pending.pop(link.request)
            groups.setdefault(old, []).append(result)
            if link.after != old:
                if old in moves or link.after in children or link.after in self.state:
                    return self.stop()
                moves[old] = link.after
                children.add(link.after)
        self.pending = None
        visited = 0
        for name in groups.keys() - children:
            history, _ = self.state.pop(name, ((), EMPTY))
            union = 0
            directions = []
            while name in groups:
                visited += 1
                for result in groups[name]:
                    union |= result.raw
                    directions.append(tuple(s[3:5] if s else None for s in result.signals))
                if name not in moves:
                    break
                self.closed.add(name)
                name = moves[name]
            previous = tuple(d[0] if all(x == d[0] for x in d) else None
                             for d in zip(*directions, strict=True))
            self.state[name] = ((*history, (self.last, union))[-(WIDTH-1):], previous)
        if visited != len(groups):
            return self.stop()
        return True
