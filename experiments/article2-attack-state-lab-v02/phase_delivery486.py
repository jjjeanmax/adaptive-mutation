"""Join pre-operation observations for a trusted sequential task.

No access decisions. The caller supplies separately bound, already arrived
operation classes. None means unavailable at the decision point. Only the
primary channel has completion codes, and only after prediction.
"""
from phase_request_exclusions import Stream
from phase_request_graph402 import _check_op, _check_code


class _Lane:
    def __init__(self, source, product, method):
        self.base = Stream(*source)
        self.product = product.start()
        self.joint = method.rows[0]
        self.started = False

    def issue(self, rank, op):
        if op is None:
            self.product.completed(None)
            return (0, 0, 0)
        verb = 'GET' if op in 'GDCRX' else 'POST'
        raw = self.base.issue(rank, verb, op)
        _, _, event, simple = self.product.request(op)
        chosen = self.joint.get((raw, op, event, simple), raw)
        if chosen != raw and (raw.bit_count() < 2 or chosen != event or
                              chosen != simple or chosen.bit_count() != 1 or not chosen & raw):
            raise ValueError('incompatible refinement')
        self.started = True
        return raw, chosen, simple

    def finish(self, status):
        if self.started:
            self.base.finish(status)
            self.product.completed(status)
            self.started = False


class Observer:
    """One new observer per task. A call or an explicit absence per slot.

    Returns the original, merged and split histories in that order. Each
    yields the replicated 369, joint 485C and simple direct answers.
    """
    def __init__(self, source, product, method):
        self.original = _Lane(source, product, method)
        self.merged = _Lane(source, product, method)
        self.next = 0
        self.pending = None

    def issue(self, rank, primary, backup):
        if self.pending is not None or type(rank) is not int or rank != self.next:
            raise ValueError('unexpected position')
        for op in (primary, backup):
            if op is not None:
                _check_op(op)
        if primary and backup and primary != backup:
            raise ValueError('sources disagree')
        base = self.original.issue(rank, primary)
        joint = self.merged.issue(rank, primary or backup)
        self.pending = primary is not None
        self.next += 1
        return base, joint, base if primary else joint

    def finish(self, status):
        if self.pending is None or (not self.pending and status is not None):
            raise ValueError('no primary submission for this response')
        _check_code(status)
        self.original.finish(status)
        self.merged.finish(status)
        self.pending = None
