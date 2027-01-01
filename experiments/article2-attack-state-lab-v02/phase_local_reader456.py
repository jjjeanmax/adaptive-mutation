"""Direct phase lookup at a reader with a single outstanding request.

Compile the eight possible choices for each observed training history.
No live continuation is needed to prepare the static table. Other histories
use the unchanged estimator, including input validation.
"""
from types import MappingProxyType
from phase_request_graph402 import OPS
from phase_neighbour455 import WIDTH, validate


class LocalTable:
    __slots__ = ('_fallback','rows')

    def __init__(self, issue, histories):
        rows = {}
        for history in histories:
            validate(history,'G')
            if history not in rows:
                rows[history] = MappingProxyType({op:issue(history,op) for op in sorted(OPS)})
        self.rows = MappingProxyType(rows)
        self._fallback = issue

    def issue(self, history, op):
        # Reject malformed types even if they hash like a valid history.
        validate(history,op)
        row = self.rows.get(history)
        return row[op] if row is not None else self._fallback(history,op)


class ReadContext:
    """Immutable pairs copied from a trusted dispatcher. Exactly one claim."""
    __slots__ = ('_owner','_rank','_history','_kind','_spent')

    def __init__(self, owner, rank, history, kind):
        if (owner is None or type(rank) is not int or rank < 0 or
                type(history) is not tuple or len(history)!=min(rank,WIDTH)):
            raise ValueError('bad generation, position or prefix')
        validate(history,kind)
        self._owner,self._rank,self._history,self._kind = owner,rank,history,kind
        self._spent = False

    def claim(self, table, owner, rank, kind):
        if self._spent:
            return None
        self._spent = True
        if (owner is not self._owner or type(rank) is not int or rank!=self._rank
                or type(kind) is not str or kind!=self._kind):
            return None
        # The validated prefix only contains immutable tuples, str and int.
        row = table.rows.get(self._history)
        return row[kind] if row is not None else table._fallback(self._history,kind)
