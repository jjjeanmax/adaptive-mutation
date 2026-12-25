"""Passive request estimates with no response field in the model.

Only methods and resource equality in one known server lineage are used.
Lineage, task purpose and status are not interchangeable. No actuation.
"""
from collections import deque
from typing import NamedTuple

from phase_request_history import ALL, HISTORY, MIN_SUPPORT, Query, key, query_ok, decide


class BoundCall(NamedTuple):
    query: Query
    after: str


class View(NamedTuple):
    mask: int = ALL
    level: int = -1
    counts: tuple = ()


def describe(rows, q):
    """Previous method runs, recent repetition, diversity of preceding POSTs."""
    verb = int(q.method=='POST')
    methods = tuple(m for m,_ in rows)
    last = methods[-1] if methods else -1
    posts = [o for m,o in rows if m][-4:]
    diversity = len(set(posts))
    recent = rows[-8:]
    run = 0
    prev = 0
    for m,_ in reversed(rows):
        if not prev and m==last:
            run += 1
        elif m!=last:
            prev += 1
        else:
            break
    repeated = any(o==q.resource for _,o in recent)
    short = (verb, last, min(run,4))
    core = short + (len(posts),diversity)
    context = core + (min(prev,4), repeated, min(run,12))
    history = context + (len(set(o for _,o in recent)), methods[-4:])
    return ((verb,), short, core, context, history, history+(methods[-8:],))


def lookup(table, vector, cutoff):
    if vector is not None:
        for i in reversed(range(len(vector))):
            counts = table[i].get(vector[i])
            if counts and sum(counts)>=MIN_SUPPORT:
                return View(decide(counts,cutoff).phases,i,counts)
    return View()


class Predictor:
    """One trusted namespace, increasing group times. Bind only after the group.

    Deliberately reject ordinary Completion records: the observer needs only
    the two keys and what was observable when the request arrived.
    """
    def __init__(self, fitted):
        self.table,self.cutoff = fitted
        self.last = -1
        self.valid = True
        self.history = {}
        self.closed = set()
        self.requests = set()

    def vector(self,tick,q):
        if not (self.valid and type(tick) is int and self.last<tick and query_ok(q)
                and q.before not in self.closed and q.request not in self.requests):
            return None
        return describe(tuple(self.history.get(q.before,())),q)

    def view(self,tick,q):
        return lookup(self.table,self.vector(tick,q),self.cutoff)

    def infer(self,tick,q):
        return self.view(tick,q).mask

    def commit(self,tick,group,*,complete=True):
        if not (self.valid and complete is True and type(tick) is int and self.last<tick
                and type(group) is tuple and 0<len(group)<=4096):
            self.valid = False
            return
        self.last = tick
        for item in group:
            if not (type(item) is BoundCall and query_ok(item.query) and key(item.after)):
                self.valid = False
                return
            q,new = item
            if (q.request in self.requests or q.before in self.closed or new in self.closed
                    or (new!=q.before and new in self.history)):
                self.valid = False
                return
            self.requests.add(q.request)
            log = self.history.setdefault(q.before,deque(maxlen=HISTORY))
            log.append((int(q.method=='POST'),q.resource))
            if new!=q.before:
                self.closed.add(q.before)
                self.history[new] = self.history.pop(q.before)
