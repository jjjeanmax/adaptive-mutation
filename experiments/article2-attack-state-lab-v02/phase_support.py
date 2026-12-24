"""Passive per-class event support. Only arrived fragments enter the state."""
from statistics import median

from phase_gaps import ALL, NAMES, ms
from phase_order import _groups
from phase_transition import TransitionStream

VIEWS = ('full', 'residual')
LIMIT = 16


def fragments(history, lex):
    """Emit the end and visible suffix of each group, including an incomplete last group."""
    groups = _groups([(a, j) for a, j, _ in history], .020)
    raw, rest = [], []
    for group in groups:
        for seq, target in ((group, raw), (lex.partition(group)[0], rest)):
            if seq:
                target.append((seq[-1][0], tuple(k for _, k in seq[-LIMIT:])))
    return raw, rest


def summarize(series, end):
    """Relative age is absent until three intervals have been seen."""
    if not series:
        return [0, 0, 0, -1, -1, -1, -1]
    stamps = [s for s, w in series]
    intervals = [b-a for a,b in zip(stamps,stamps[1:])][-8:]
    age = end - stamps[-1]
    if len(intervals) >= 3:
        pace = median(intervals)
        ratio = round(min(8., age / pace), 3)
        scale = ms(pace)
    else:
        ratio, scale = -1., -1
    return [len(series),sum(t >= end-.2 for t in stamps),sum(t >= end-.5 for t in stamps),
            ms(age), scale, ratio, series[-1][1]]


class Support:
    """Positive evidence is learned only on r05 train. Missing patterns do not imply q0."""
    def __init__(self, rows):
        self.by_view = []
        if set(rows) != set(VIEWS):
            raise ValueError('missing vocabulary')
        for view in VIEWS:
            table = {}
            totals = [0]*6
            for key, counts in rows[view]:
                word = tuple(key)
                if (not 0 < len(word) <= LIMIT or any(type(j) is not int or j not in NAMES for j in word)
                        or word in table or len(counts) != 6 or
                        any(type(v) is not int or v < 0 for v in counts) or not sum(counts)):
                    raise ValueError('invalid support')
                table[word] = counts
                for j,v in enumerate(counts):
                    totals[j] += v
            if min(totals) <= 0:
                raise ValueError('unrepresented class')
            lookup = {}
            for word, counts in table.items():
                # Normalize by labelled exposure in each class, then give
                # every class equal prior weight. Ignore singleton words.
                if sum(counts) < 3:
                    continue
                freq = [(v+.5)/(n+.5*len(table)) for v,n in zip(counts,totals)]
                total = sum(freq)
                lookup[word] = tuple(u/total for u in freq)
            self.by_view.append(lookup)

    def project(self, history, lex, t):
        out = []
        for words,lookup in zip(fragments(history,lex), self.by_view, strict=True):
            rows = [(end, lookup.get(word)) for end,word in words]
            out.extend((len(rows),sum(p is None for _,p in rows)))
            for q in ALL:
                supported = [(s,p[q]) for s,p in rows if p and p[q] >= .5]
                out.extend(summarize(supported,t))
                out.extend(p[q] if p else -1. for s,p in rows[-3:])
                out.extend([-1.] * max(0,3-len(rows)))
        return out


class SupportStream:
    def __init__(self, words, base, vocabulary):
        self.state = TransitionStream(words, base)
        self.support = Support(vocabulary)

    def close(self, scope):
        self.state.close(scope)

    def cut(self, scope, t, events, sources):
        prior, _, z = self.state.cut(scope, t, events, sources)
        if z is None:
            return prior.reason, None, None
        raw = self.state.stream
        tick,h,_ = raw.rows[scope]
        return 'observed', z, z+self.support.project(h,raw.lex,tick*.05)


def predict(state, heads, key, t, batch, sources):
    status, z, x = state.cut(key,t,batch,sources)
    return tuple(heads[name].score(row,status) for name,row in
                 (('transition',z),('support',x),('weighted',x)))
