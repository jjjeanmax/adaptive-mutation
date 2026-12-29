"""Passive sequence evidence on trusted, locally correlated observations.

One feed per ordered adapter. Receipt tokens must be unique and bindings
validated by the caller. No labels, paths, clock time, IDs or adjacent
tasks appear in a lookup key. No estimate here authorizes action.
"""
from typing import NamedTuple

ALL = 63
WINDOW = 250_000_000
VIEWS = ("kind", "merged", "split")
ARMS = ("base",) + tuple(v+"_"+r for v in VIEWS for r in
                        ("evidence", "guard", "refined", "modal"))
MERGE = str.maketrans({"H": "F", "J": "F"})


def symbol(kind, sub=None):
    if kind == 4:
        return sub if sub in ("H", "J") else "?"
    return "?DCO?RX"[kind] if type(kind) is int and 0 <= kind <= 6 else "?"


def outcome(status):
    if type(status) is not int or not 100 <= status <= 599:
        return ""
    if 200 <= status < 300:
        return "+"
    return "-" if status in (401, 403) else "!" if status == 404 else "*"


def extend(history, op, status):
    mark = outcome(status)
    if not mark or op == "?":
        return ""
    if op == "O" and mark == "+":
        history = ""
    return history[-6:] + op + mark


def signatures(history, op):
    key = history + op
    return op, key.translate(MERGE), key


def estimates(tables, baseline, keys):
    if not 1 <= baseline <= ALL:
        raise ValueError("invalid candidate set")
    masks, lengths = [baseline], []
    for view, key in zip(VIEWS, keys, strict=True):
        table = tables[view]
        depth = -1
        support = mode = ALL
        if key[-1] != "?":
            for j in range(0, len(key), 2):
                entry = table.get(key[j:])
                if entry is not None:
                    support, mode = entry[:2]
                    depth = (len(key)-j)//2
                    break
        guard = refined = baseline
        if baseline != ALL and key[-1] != "?":
            if not (baseline & support):
                guard |= support
            if len(key) >= 3 and key[-3:] not in table:
                guard |= 1
            refined = guard
            if (depth >= 2 and depth == len(key)//2 and baseline.bit_count() > 1
                    and support.bit_count() == 1 and baseline & support):
                refined = support
        masks.extend((support, guard, refined, mode))
        lengths.append(depth)
    return tuple(masks), tuple(lengths), keys


class Entry(NamedTuple):
    at: int
    service: int
    token: str
    history: str
    ready: bool


class History:
    """Issue before close. A later receipt can release only its own result."""

    def __init__(self):
        self.last = {}
        self.time = -1
        self.touched = set()
        self.pending = None

    def issue(self, at, q, receipts, sub=None, *, changed=False):
        if self.pending is not None or at < self.time:
            raise ValueError("invalid observation order")
        if changed:
            self.last.clear()
        if at != self.time:
            self.touched.clear()
        self.time = at
        for ack in receipts:
            row = self.last.get(ack.after)
            if (row and row.token == ack.token and row.at <= ack.stamp < at):
                self.last[ack.after] = row._replace(ready=True)
        before = q.before
        prev = self.last.pop(before, None)
        tied = before in self.touched
        self.touched.add(before)
        prior = ""
        if (before and not tied and prev and prev.ready and prev.service == q.service
                and 0 < at - prev.at <= WINDOW):
            prior = prev.history
        op = symbol(q.kind, sub)
        self.pending = q, op, prior, tied
        return signatures(prior, op)

    def close(self, result):
        if self.pending is None or self.pending[0].token != result.token:
            raise ValueError("unmatched result")
        q, op, prior, tied = self.pending
        self.pending = None
        after = result.after
        if q.before != after:
            collision = self.last.pop(after, None)
            tied |= after in self.touched or collision is not None
            self.touched.add(after)
            if op != "O" or outcome(result.status) != "+":
                return
        if not after or not q.before or tied:
            return
        history = extend(prior, op, result.status)
        if history:
            self.last[after] = Entry(self.time, q.service, q.token, history, False)
