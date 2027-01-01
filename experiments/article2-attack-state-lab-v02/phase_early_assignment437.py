"""One serial executor, one prediction per committed assignment.

An early observation is tentative. It is never a phase response until the
authoritative binding arrives. A later update must have a higher generation,
even when the recipient returns to the previous work. No concurrent writers
are supported between the final consume and the read.
"""
from types import MappingProxyType
from typing import NamedTuple
from phase_request_graph402 import ALL, OPS, _check_op, _check_code


class Binding(NamedTuple):
    command: int
    generation: int
    step: int
    revision: int
    owner: int
    session: int
    operation: str


def valid(binding):
    return (type(binding) is Binding and type(binding.operation) is str
            and binding.operation in OPS
            and type(binding.command) is int and binding.command>0
            and type(binding.generation) is int and binding.generation>0
            and type(binding.step) is int and binding.step>0
            and type(binding.revision) is int and binding.revision>0
            and type(binding.owner) is int and binding.owner>0
            and type(binding.session) is int and binding.session>0)


class Index:
    """Compile the training table only. A row is independent of task identity."""
    def __init__(self,model):
        if model.depth!=3:
            raise ValueError('depth')
        rows = {}
        for (history,op),mask in model.table.items():
            rows.setdefault(history,{})[op] = mask
        self.rows = MappingProxyType({h:MappingProxyType(row) for h,row in rows.items()})
        self.empty = MappingProxyType({})

    def histories(self,entries):
        # The application has already checked the shape and ownership of its ledger.
        return {(s,v,k):self.rows.get(h,self.empty) for s,v,k,h in entries}


def validate(entries):
    """Check immutable records on intake, before assignment to a command."""
    if type(entries) is not tuple or not entries:
        raise ValueError('entries')
    steps,owners = set(),set()
    for s,v,k,h in entries:
        if (any(type(n) is not int or n<=0 for n in (s,v,k))
                or s in steps or k in owners or type(h) is not tuple or len(h)>3):
            raise ValueError('invalid history')
        for item in h:
            if type(item) is not tuple or len(item)!=2:
                raise ValueError('invalid completion')
            _check_op(item[0])
            _check_code(item[1])
        steps.add(s)
        owners.add(k)


class Pending:
    """Only trusted, validated binding records are used by the executor."""
    __slots__ = ('initial','mask','rows')

    def __init__(self,rows,initial):
        if not valid(initial):
            raise ValueError('initial')
        self.rows = MappingProxyType(dict(rows))
        self.initial = initial
        row = rows.get((initial.step,initial.revision,initial.owner))
        if row is None:
            raise ValueError('foreign initial')
        self.mask = row.get(initial.operation,ALL)

    def consume(self,current):
        answer = self.receive(current)
        return answer[1] if answer is not None else None

    def receive(self,current):
        # The caller validates the final ledger record independent of prediction.
        original = self.initial
        self.initial = None
        if original is None or not valid(current):
            return None
        if current==original:
            return original,self.mask
        if (original.command!=current.command or original.operation!=current.operation
                or current.generation<=original.generation):
            return None
        other = self.rows.get((current.step,current.revision,current.owner))
        return None if other is None else (current,other.get(current.operation,ALL))
