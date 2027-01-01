"""Passive two-queue readout under an explicit trusted source binding.

The producer owns a serial stream per source. A batch closes after all
replies. Applying a local capability is single-use, even on a failed check.
No remote authorization follows. The controller does not use this output.
"""
from functools import lru_cache

from phase_marginal447 import Counts, maximum, NONE
from phase_pair_evidence446 import _check_op
from phase_request_graph402 import _check_code
from phase_transition446 import Guard, POLICIES


ARMS = ("base","weighted","mixture","bound","hidden","safe","drop","loss")
PRIOR = POLICIES.index("rare_change")


class Ticket:
    """One trusted dispatch, scoped to queue instance and task object."""
    __slots__ = ("owner", "task", "kind", "value")

    def __init__(self, owner, task, kind, value):
        _check_op(kind)
        if type(owner) is not object or type(task) is not object or owner is task:
            raise ValueError("need distinct instance and task handles")
        self.owner, self.task, self.kind, self.value = owner, task, kind, value

    def consume(self, owner, task, kind):
        if self.task is None:
            raise ValueError("already consumed")
        expected, self.task = self.task, None
        if self.owner is not owner or expected is not task or self.kind != kind:
            raise ValueError("mismatched assignment")
        return self.value


class Rule:
    def __init__(self, answer, model, counts):
        if not isinstance(counts, Counts):
            raise ValueError("expected training table")

        @lru_cache(maxsize=8192)
        def own(history, code, op, baseline):
            # A missing partner row never erases a known own-line code.
            row = counts.table.get((history,code)) or counts.table.get((history,None))
            return (maximum(row.get(op,NONE)) if row else 0) or baseline

        @lru_cache(maxsize=8192)
        def context(states):
            return Guard(model,answer,states)

        @lru_cache(maxsize=32768)
        def lookup(histories,codes,op,other):
            state = (histories[0],histories[1],None,None)
            f = context((state,))
            b = f.b[op]
            w = f.paired(op,other)[1] if other is not None else f.propose(op)[PRIOR]
            _, mix = counts.estimate(f.histories,op,other,codes,w,b)
            h, = f.histories
            direct = tuple(own(h[i],codes[i],op,b[i]) for i in (0,1))
            hidden = tuple(own(h[i],None,op,b[i]) for i in (0,1))
            return b,w,mix,direct,hidden
        self.lookup = lookup


class QueueEstimate:
    """An observed submission can see only the jobs already admitted.

    The caller invokes issue() before sending each job. Closure on the
    application side is observed once per step. On any error discard state.
    """
    def __init__(self, rule):
        self.rule = rule
        self.histories = [(),()]
        self.codes = [None,None]
        self.loss = [None,None]
        self.open = {}
        self.sent = set()
        self.rank = 0

    def accept(self, j, op):
        if type(j) is not int or j not in (0,1) or j in self.open:
            raise ValueError("owner busy or invalid")
        _check_op(op)
        self.open[j] = op

    def issue(self, j):
        if type(j) is not int or j not in self.open or j in self.sent:
            raise ValueError("unavailable assignment")
        op, other = self.open[j], self.open.get(1-j)
        self.sent.add(j)
        def evaluate(codes):
            return self.rule.lookup(tuple(self.histories),tuple(codes),op,other)
        base,w,m,d,h = evaluate(self.codes)
        missing = evaluate(self.loss)[3][j]
        safe = d[j] | h[j] | base[j]
        drop = d[0] | d[1] if self.rank % 16 == 0 else d[j]
        self.rank += 1
        return base[j],w[j],m[j],d[j],h[j],safe,drop,missing

    def finish(self, results):
        if not self.sent or self.sent != set(results) or self.sent != set(self.open):
            raise ValueError("missing assignment or reply")
        for i,j in enumerate(self.open):
            code = results[j]
            _check_code(code)
            self.histories[j] = self.histories[j][-2:] + (((self.open[j],False),None),)
            self.codes[j] = code
            self.loss[j] = None if (self.rank - len(self.open) + i) % 32 < 4 else code
        self.open.clear()
        self.sent.clear()
