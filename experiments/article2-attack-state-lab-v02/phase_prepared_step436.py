"""Compile one imminent, ordered handover from a trusted local intake.

No choices survive the first call. The candidate calculation is independent
of both the selected step and the next operation. Integrity of the pair of
coordinates supplied by the executor is an explicit assumption.
"""
from phase_consumed_step436 import Answer, Frontier, UNKNOWN, ALL
from phase_request_graph402 import OPS


class Prepared:
    __slots__ = ('_answers','_next')

    def __init__(self,model,entries,expected=1):
        if type(expected) is not int or expected<1:
            raise ValueError('intake')
        guard = Frontier(model)
        for step,version,history in entries:
            guard.append(step,version,history)
        self._next = expected
        self._answers = {(step,version,op): Answer(step,model.table.get((history,op),ALL))
                         for step,(version,history) in guard.live.items() for op in OPS}

    def __call__(self,ordinal,op,step,version):
        # Serial executor only. Keep the table alive until disposal after use.
        # Mark spent before any check, also on malformed or missing receipts.
        expected = self._next
        self._next = None
        if (type(ordinal) is int and ordinal==expected and type(op) is str
                and type(step) is int and type(version) is int):
            return self._answers.get((step,version,op),UNKNOWN)
        return UNKNOWN
