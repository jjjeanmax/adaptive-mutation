"""Fifty millisecond passive phase confirmation, scoped to one observation stream."""
from math import isfinite
from statistics import median

from phase_density import DensityStream
from phase_gaps import NAMES, ms
from phase_order import _groups
from phase_survival import Survival

LAG = 1
MARGIN = .003
COMPACT = 35
SPANS = (.05, .15, .30, 1.)
WIDTHS = {'joint50': COMPACT, 'onset': COMPACT + 6 + len(SPANS)*(6+2*(6+len(NAMES)))}


def summary(rows, end):
    """Integer ages and gaps. No global clock or object identity."""
    gaps = [b[0]-a[0] for a, b in zip(rows, rows[1:])]
    out = [len(rows), ms(end-rows[-1][0]) if rows else -1,
           ms(rows[-1][0]-rows[0][0]) if rows else -1,
           ms(gaps[-1]) if gaps else -1, ms(median(gaps)) if gaps else -1,
           sum(d <= .001 for d in gaps)]
    counts = [0]*len(NAMES)
    for _, symbol in rows:
        counts[NAMES[symbol]] += 1
    return out + counts


def evidence(history, end, lex):
    """Attribute late arrivals by occurrence. Split words only at observed gaps."""
    boundary = round(end-.05, 10)
    incoming = [(a, b) for a, _, b in history if b >= boundary]
    ages = [ms(b-a) for a, b in incoming]
    out = [len(incoming), sum(a < boundary for a, _ in incoming),
           max(ages, default=-1), median(ages) if ages else -1,
           ms(end-max(a for a, _ in incoming)) if incoming else -1,
           ms(end-max(b for _, b in incoming)) if incoming else -1]
    chunks = [(group, lex.partition(group)) for group in
              _groups([(a, j) for a, j, _ in history], .02)]
    for span in SPANS:
        left = round(end-span, 10)
        current = [(g, p) for g, p in chunks if g[-1][0] >= left]
        # Counts of fragments refer to complete groups ending in the interval.
        # Histograms and gaps count only individual events inside it.
        out.extend([len(current), sum(tuple(j for _, j in g) in lex.exact for g, _ in current),
                    sum(p[1] for _, p in current), sum(p[2] for _, p in current),
                    len(current[-1][0]) if current else 0,
                    len(current[-1][1][0]) if current else 0])
        out.extend(summary([e for g, _ in current for e in g if e[0] >= left], end))
        out.extend(summary([e for _, p in current for e in p[0] if e[0] >= left], end))
    return out


class PairStream:
    """Emit the current baseline features and a pair for the last two cuts."""
    def __init__(self, words, base, vocabulary):
        self.core = DensityStream(words, base, vocabulary)
        self.past = {}

    def close(self, scope):
        self.core.close(scope)
        self.past.pop(scope, None)

    def cut(self, scope, t, batch, sources):
        status, _, y, z = self.core.cut(scope, t, batch, sources)
        if status in ('missing_source', 'recovering'):
            self.past.pop(scope, None)
            return status, None, None, None
        # Both sets of unscaled relative scores are available even if local
        # references are missing. Neither learned head uses resource names.
        current = y[:17] if y is not None else None
        joint = None
        if scope in self.past and current is not None:
            previous = self.past[scope]
            raw = self.core.core.state.stream
            tick, history, _ = raw.rows[scope]
            joint = current + [int(previous is not None)] + (previous or [-1]*17)
            joint += evidence(history, tick*.05, raw.lex)
        self.past[scope] = current
        return ('observed' if y is not None else status), y, z, joint


class IntervalModel(Survival):
    """Use the same numeric seven-outcome inference, with a named feature width."""
    def __init__(self, model, name):
        self.bias = model['base']
        self.trees = model['trees']
        self.temp = model['temperature']
        self.threshold = model['threshold']
        self.columns = model['columns']
        if not (len(self.bias) == 7 and all(map(isfinite, self.bias)) and
                len(self.trees) == 7 * 80 and .05 <= self.temp <= 20 and
                .5 <= self.threshold < 1 and self.columns == WIDTHS[name]):
            raise ValueError('bad model')
        for tree in self.trees:
            if not tree:
                raise ValueError('empty tree')
            for i, (k, split, left, right, value) in enumerate(tree):
                if not (isfinite(value) and isfinite(split) and type(k) is int and
                        type(left) is int and type(right) is int and
                        ((k == -1 and left == right == 0) or
                         (0 <= k < self.columns and i < left < len(tree) and i < right < len(tree)))):
                    raise ValueError('invalid tree')


def predict(pair, heads):
    """Always return a set, including when there was no usable observation."""
    if pair is not None and len(pair) != WIDTHS['onset']:
        raise ValueError('bad feature count')
    return {name: heads[name].score(None if pair is None else pair[:n])
            for name, n in WIDTHS.items()}
