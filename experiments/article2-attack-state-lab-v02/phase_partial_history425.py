"""Partial histories of serial task observations, with ordinals before loss."""
from phase_request_graph402 import ALL, _check_code, _check_op
from phase_short_memory424 import ShortMemory


class PartialHistory:
    """Return the union on every matching *training* history across a gap.

    The caller must pass the empirical union table (not the modal table)
    alongside the point predictor. A surviving tuple with code None is
    an observed operation with its missing-code symbol. A bare None
    represents an entirely unobserved operation. Neither is a task start.
    """
    def __init__(self, point, union):
        if not isinstance(point, ShortMemory) or not isinstance(union, ShortMemory):
            raise TypeError('expected two short-memory tables')
        if (point.depth != union.depth or point.table.keys() != union.table.keys()
                or any(m & ~union.table[k] for k,m in point.table.items())):
            raise ValueError('incompatible training supports')
        self.point = point
        self.depth = point.depth
        self.index = {}
        for (history, op),mask in union.table.items():
            for hidden in range(1,1<<len(history)):
                key = tuple(None if (hidden>>i)&1 else p for i,p in enumerate(history)), op
                self.index[key] = self.index.get(key,0) | mask

    def cursor(self):
        return PartialCursor(self)


class PartialCursor:
    def __init__(self, model):
        self.model = model
        self.history = ()
        self.pending = None
        self.next = 0

    def issue(self, number, op):
        if self.pending is not None or type(number) is not int or number < self.next:
            raise ValueError('invalid ordinal or pending operation')
        _check_op(op)
        d = self.model.depth
        missing = min(number - self.next,d)
        if missing:
            self.history = (*self.history, *(None,)*missing)[-d:]
        self.pending = number,op
        table = self.model.index if None in self.history else self.model.point.table
        return table.get((self.history,op),ALL)

    def finish(self, status):
        if self.pending is None:
            raise ValueError('no pending operation')
        _check_code(status)
        number, op = self.pending
        if self.model.depth:
            self.history = (*self.history,(op,status))[-self.model.depth:]
        self.next = number + 1
        self.pending = None
