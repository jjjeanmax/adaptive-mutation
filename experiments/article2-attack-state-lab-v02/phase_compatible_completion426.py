"""Short histories with operation-level evidence and unobserved completions.

The full-history predictor is preserved on intact positions. If there is a
gap, OR the phases of all compatible complete training tuples. Unknown
status matches every status for that operation, not a learned loss pattern.
Use one cursor per trusted serial assignment.
"""
from functools import lru_cache

from phase_short_memory424 import ShortMemory
from phase_request_graph402 import ALL, _check_code, _check_op


class Compatible:
    def __init__(self, point, union):
        if (not isinstance(point, ShortMemory) or not isinstance(union, ShortMemory)
                or point.depth!=union.depth or point.table.keys()!=union.table.keys()
                or any(mask & ~union.table[k] for k,mask in point.table.items())):
            raise ValueError('incompatible supports')
        self.point = point
        self.depth = point.depth
        index = {}
        for (history,op),mask in union.table.items():
            if any(code is None for _,code in history):
                continue
            index.setdefault((len(history),op), []).append((history,mask))
        self.rows = {k:tuple(v) for k,v in index.items()}
        self.query = lru_cache(maxsize=4096)(self._query)

    def _query(self, history, op):
        mask = 0
        for seq, phases in self.rows.get((len(history),op), ()):
            if all(item is None or (item[0]==actual[0] and
                   (item[1] is None or item[1]==actual[1]))
                   for item,actual in zip(history,seq,strict=True)):
                mask |= phases
        return mask or ALL

    def cursor(self):
        return Cursor(self)


class Cursor:
    def __init__(self,model):
        self.model = model
        self.history = ()
        self.pending = None
        self.next = 0

    def issue(self, rank, op, *, prior=None):
        if self.pending is not None or type(rank) is not int or rank<self.next:
            raise ValueError('invalid serial or incomplete operation')
        _check_op(op)
        if prior is not None:
            _check_op(prior)
            if rank==self.next:
                raise ValueError('no gap before current operation')
        d = self.model.depth
        gap = min(rank-self.next,d)
        if gap:
            tail = None if prior is None else (prior,None)
            self.history = (*self.history,*(None,)*(gap-1),tail)[-d:]
        if any(x is None or x[1] is None for x in self.history):
            mask = self.model.query(self.history, op)
        else:
            mask = self.model.point.table.get((self.history,op), ALL)
        self.pending = rank,op
        return mask

    def finish(self, status):
        if self.pending is None:
            raise ValueError('no visible request')
        _check_code(status)
        rank,op = self.pending
        d = self.model.depth
        self.history = (*self.history,(op,status))[-d:] if d else ()
        self.next = rank+1
        self.pending = None


class Guarded:
    """Refine the incomplete-history baseline only for allowed singleton moves.

    'rule' is a frozen Filter learned on distinct calibration assignments.
    The original estimate remains the fallback when the new type is late,
    unavailable, contradictory, or does not yield one accepted phase.
    """
    def __init__(self,model,rule):
        from phase_request_calibrated import Filter
        if not isinstance(model,Compatible) or not isinstance(rule,Filter):
            raise TypeError('expected a compatible history model and frozen filter')
        self.unknown = model.cursor()
        self.typed = model.cursor()
        self.rule = rule

    def issue(self,rank,op,*,prior=None):
        typed=self.typed.issue(rank,op,prior=prior)
        before=self.unknown.issue(rank,op)
        if typed.bit_count()==1 and before & typed:
            return self.rule.decide(before,typed,op)
        return before

    def finish(self,status):
        self.typed.finish(status)
        self.unknown.finish(status)
