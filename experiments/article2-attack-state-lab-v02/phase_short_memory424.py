"""Short-history passive estimator for an already separated, serial task.

A missing status is representable. If an operation itself is missing, discard
the cursor. A new task needs a fresh cursor. No permissions are inferred.
"""
from types import MappingProxyType
from phase_request_graph402 import ALL, _check_op, _check_code


class ShortMemory:
    def __init__(self, depth, table):
        if type(depth) is not int or depth not in range(4):
            raise ValueError('depth')
        validated = {}
        for (history,op),mask in table.items():
            _check_op(op)
            if type(history) is not tuple or len(history)>depth:
                raise ValueError('history')
            for prior,code in history:
                _check_op(prior)
                _check_code(code)
            if type(mask) is not int or not 1<=mask<=ALL:
                raise ValueError('mask')
            validated[history,op] = mask
        self.depth = depth
        self.table = MappingProxyType(validated)

    def cursor(self):
        return Cursor(self)


class Cursor:
    def __init__(self, model):
        self.model = model
        self.history = ()
        self.pending = None
        self.next = 0

    def issue(self, number, op):
        if self.pending is not None or type(number) is not int or number!=self.next:
            raise ValueError('incomplete history or pending call')
        _check_op(op)
        self.pending = op
        return self.model.table.get((self.history,op), ALL)

    def finish(self, status):
        if self.pending is None:
            raise ValueError('missing operation')
        _check_code(status)
        if self.model.depth:
            self.history = (*self.history,(self.pending,status))[-self.model.depth:]
        self.next += 1
        self.pending = None
