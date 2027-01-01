"""Lossless transfer of a six-phase estimate at completed operation boundaries.

A state is identified by its future masks, including missing-code transitions.
Instances are local to a frozen model. The channel must validate the task and
model independently. No field in a snapshot identifies intent or termination.
"""
from functools import reduce
from operator import or_

from phase_scope467 import ALPHABET
from phase_request_graph402 import _check_code


def catalogue(root):
    """Stable BFS ids. None is a missing code. Unseen concrete codes reset."""
    rows = [root]
    index = {id(root): 0}

    def add(row):
        if id(row) not in index:
            index[id(row)] = len(rows)
            rows.append(row)
        return index[id(row)]

    out = []
    for row in rows:
        result = {}
        for op in sorted(ALPHABET):
            mask, partial, choices = row[op]
            dest = {None: add(partial)}
            for code in sorted(choices):
                dest[code] = add(choices[code])
            result[op] = mask, dest
        out.append(result)
    return out


def partition(rows):
    # All rows in 467b share a code alphabet for a given request. Include
    # reset for a code absent in any row, even with a nonuniform alphabet.
    ops = sorted(ALPHABET)
    codes = {op: [None]+sorted({k for r in rows for k in r[op][1] if k is not None})
             for op in ops}
    classes = [0]*len(rows)
    sizes = [1]
    while True:
        groups = {}
        refined = []
        for i,row in enumerate(rows):
            key = (classes[i],tuple((row[o][0],tuple(classes[row[o][1].get(k,0)]
                                                       for k in codes[o])) for o in ops))
            refined.append(groups.setdefault(key,len(groups)))
        if refined == classes:
            return classes, sizes
        sizes.append(len(groups))
        classes = refined


class Machine:
    def __init__(self, root, *, merge=True):
        rows = catalogue(root)
        self.raw_count = len(rows)
        if merge:
            labels, self.sizes = partition(rows)
        else:
            labels, self.sizes = list(range(len(rows))),[len(rows)]
        self.blocks = tuple(labels)
        self.rows = []
        for i, block in enumerate(labels):
            if block == len(self.rows):
                self.rows.append({op:(m,{k:labels[v] for k,v in links.items()})
                                  for op,(m,links) in rows[i].items()})
        self.all = frozenset(range(len(self.rows)))

    def start(self, states=(0,)):
        # No checkpoint corresponds to *all* states, not to the start.
        return Observer(self, self.all if states is None else frozenset(states))


class Observer:
    """One incarnation of a logical task. Withdraw only on terminal evidence."""
    def __init__(self, table, states):
        if not states or any(type(i) is not int or i not in table.all for i in states):
            raise ValueError('invalid classes')
        self.table, self.states = table, states
        self.pending = None
        self.closed = False

    def begin(self, op):
        if self.closed or self.pending is not None or type(op) is not str or op not in ALPHABET:
            raise ValueError('invalid or overlapping call')
        self.pending = op
        rows = self.table.rows
        if len(self.states)==1:
            return rows[next(iter(self.states))][op][0]
        return reduce(or_,(rows[i][op][0] for i in self.states))

    def finish(self, code):
        if self.closed or self.pending is None:
            raise ValueError('no active call')
        _check_code(code)
        rows, op = self.table.rows, self.pending
        self.states = frozenset(rows[i][op][1].get(code,0) for i in self.states)
        self.pending = None

    def export(self):
        if self.closed or self.pending is not None:
            raise ValueError('no complete checkpoint')
        return tuple(sorted(self.states))

    def withdraw(self):
        if self.closed or self.pending is not None:
            raise ValueError('cannot retire')
        self.closed = True
        self.states = frozenset()
        # Explicitly no current phase. Never silently output routine work.
        return None
