"""Passive comparisons at the boundary of one concrete insert.

A verified observation concerns the attempted write, not commit or intent.
The caller owns one serialized statement and a trusted local clock. The
registration itself is never treated as proof the row will be present.
"""
from typing import NamedTuple
from phase_request_history import ALL, key
from phase_request_sink import Operation, Sink, Commission, estimate, _operation


class RowKey(NamedTuple):
    operation: Operation
    sequence: int
    metric: str


class Result(NamedTuple):
    dispatcher: str
    holder: str
    by_order: int
    by_holder: int
    protected: int


def _valid(row):
    return (type(row) is RowKey and _operation(row.operation)
            and type(row.sequence) is int and row.sequence>=0 and key(row.metric))


def observe(mask,expected,opened,plan,grant,received,sink,at,now,*,trusted=False):
    """Three comparisons, with explicit ambiguity on absent/conflicting evidence.

    A commission from a different owner or request cannot confirm the write.
    Neither alternative is a permission check. Never overwrite the raw answer.
    """
    base = mask if type(mask) is int and 1<=mask<=ALL else ALL
    uncertain = base|1 if base!=1 else ALL
    if not (_valid(expected) and _valid(received) and received==expected
            and trusted is True and key(sink)):
        return Result('unbound','unbound',base,base,uncertain)
    op = expected.operation
    evidence = Sink(received.operation,sink,at)
    disp = estimate((base,),op,opened,plan,evidence,now,trusted=True)
    holder = estimate((base,),op,opened,grant,evidence,now,trusted=True)
    # A conflict includes legitimate misrouting. Never infer an attack from it.
    safe = base|1 if disp.relation==holder.relation=='match' else uncertain
    return Result(disp.relation,holder.relation,disp.masks[0],holder.masks[0],safe)
