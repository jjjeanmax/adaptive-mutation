"""State changes inferred from received events and a bounded history of raw scores."""
from collections import deque
from math import exp
from statistics import median

from phase_gaps import GapStream, ALL, ms
from phase_order import _groups
from state_estimator import StateDecision


def scores(head, x):
    # No previously selected temperature, threshold or calibrated probabilities
    # feed the second stage. The uncalibrated trees only saw r05 train.
    z = head.bias.copy()
    for j, tree in enumerate(head.trees):
        node = tree[0]
        while node[0] >= 0:
            node = tree[node[2] if x[node[0]] <= node[1] else node[3]]
        z[j % 6] += node[4]
    return z


def decision(head, z):
    p = [exp((s-max(z))/head.temp) for s in z]
    total = sum(p)
    p = tuple(v/total for v in p)
    q = z.index(max(z))
    if p[q] >= head.threshold:
        return StateDecision(p, (q,), 'supported')
    return StateDecision(p, ALL, 'uncertain')


def snapshot(z):
    top = max(z)
    q = z.index(top)
    return [v-top for v in z] + [top-sorted(z)[-2], q]


def chronology(history, end, lex):
    """Repeated fragment support and changes, without session or stage IDs."""
    events = [(t, j) for t, j, _ in history]
    groups = _groups(events, .02)
    pieces = []
    for group in groups:
        residual, _, _ = lex.partition(group)
        if residual:
            pieces.append(residual)
    row = []
    for sequence in (groups, pieces):
        ends = [g[-1][0] for g in sequence]
        words = [tuple(j for _, j in g) for g in sequence]
        age = end-ends[-1] if ends else 2.
        gaps = [b-a for a, b in zip(ends, ends[1:])][-8:]
        row.extend([ms(age), len(gaps), round(min(5., age/median(gaps)), 2) if gaps else -1.])
        for span in (.2, .5, 1., 2.):
            start = len(ends)
            while start and ends[start-1] >= end-span:
                start -= 1
            recent = words[start:]
            row.extend([len(recent), len(set(recent)), recent.count(recent[-1]) if recent else 0,
                        sum(a != b for a,b in zip(recent,recent[1:]))])
        for i in range(3):
            piece = sequence[-i-1] if i < len(sequence) else []
            row.extend([ms(end-piece[-1][0]), ms(piece[-1][0]-piece[0][0]),
                        len(piece), len(set(j for _,j in piece))] if piece else [-1]*4)
    return row


def movement(past, current):
    """Compare present scores with earlier cuts, excluding the current one."""
    out = []
    frames = list(past)
    for k in (1, 4, 12, 24, 40):
        seq = frames[-k:]
        out.append(len(seq))
        for j in (0, 1):
            q = current[j][7]
            if not seq:
                out.extend([-1.]*12)
                continue
            top = [a[j][7] for a in seq]
            support = [a[j][q] for a in seq]
            out.extend([sum(a[j][u] for a in seq)/len(seq) for u in range(6)])
            out.extend([top.count(q)/len(top), len(set(top)), min(support),
                        sum(support)/len(seq), support[-1]-support[0],
                        sum(a != b for a,b in zip(top,top[1:]))])
    return out


class TransitionStream:
    """One memory per verified scope. Empty windows never reuse the last class."""
    def __init__(self, words, base):
        self.base = base
        self.stream = GapStream(words)
        self.history = {}

    def close(self, scope):
        self.stream.close(scope)
        self.history.pop(scope, None)

    def cut(self, scope, t, batch, sources):
        x, status = self.stream.cut(scope, t, batch, sources)
        primary = self.base['robust']
        if x is None:
            self.history.pop(scope, None)
            return primary.score(x, status), None, None
        a = scores(self.base['control'], x)
        b = scores(primary, x)
        current = (snapshot(a), snapshot(b))
        summary = current[0]+current[1]+[int(current[0][7]==current[1][7])]
        # Instant input includes the same fixed-window summaries in both heads.
        # Longitudinal features are exclusively previous predictions and
        # repeated fragment support. Never read the start of the actual phase.
        instant = summary + x
        past = self.history.setdefault(scope, deque(maxlen=40))
        history = self.stream.rows[scope][1]
        trend = instant + movement(past, current) + chronology(history, t, self.stream.lex)
        past.append(current)
        return decision(primary, b), instant, trend


def predict(state, heads, key, t, batch, sources):
    prior, x, z = state.cut(key, t, batch, sources)
    status = 'observed' if x is not None else prior.reason
    return (prior, heads['snapshot'].score(x, status), heads['transition'].score(z, status))
