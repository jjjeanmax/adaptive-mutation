"""Two interpretations of one service adapter, with no phase labels."""
from typing import NamedTuple
from phase_request_arrival import Result
from phase_request_handler_history import OPEN
from phase_request_scoped_exchange import ScopedExchange
from phase_request_two_lines import ALL


class Interpretations(NamedTuple):
    direct: int
    waiting: int
    possible: int


def disputed(call, result, witness, checked):
    return (checked is True and witness is False and call.method == 'POST'
            and call.kind == OPEN and type(result) is Result
            and result.token == call.token and result.status == 401
            and call.before == result.after and result.joined is False)


class SourceAlternatives:
    """One direct stream and one stream with a common reporting fault.

    Only completed calls update either history. Do not mix the two local
    proof objects. Neither branch can use the current completion to predict.
    """

    def __init__(self, model, rules):
        self._states = (ScopedExchange(model, rules), ScopedExchange(model, rules))
        self._proofs = ({}, {})
        self._pending = None
        self.broken = False

    def estimate(self, at, q, receipts=(), *, notes=(), notice=None, change=None):
        if self.broken or self._pending is not None:
            self.broken = True
            return Interpretations(ALL, ALL, ALL)
        values = []
        for state, history in zip(self._states, self._proofs, strict=True):
            result = state.chain(at, q, receipts, notice=notice, change=change, notes=notes,
                                 proof=history.get(q.before))
            if state.broken:
                self.broken = True
                return Interpretations(ALL, ALL, ALL)
            values.append(result.grouped)
        self._pending = q
        return Interpretations(*values, values[0] | values[1])

    def close(self, result, witness=None, *, size=None, access_source=False):
        call = self._pending
        self._pending = None
        if self.broken or call is None:
            self.broken = True
            return
        alternate = disputed(call, result, witness, access_source)
        for k, (state, history) in enumerate(zip(self._states, self._proofs, strict=True)):
            if k and alternate:
                proof = state.close(result._replace(status=409), None,
                                    size=size, access_source=False)
            else:
                proof = state.close(result, witness, size=size, access_source=access_source)
            if state.broken:
                self.broken = True
                return
            if call.before != result.after:
                history.pop(call.before, None)
                history[result.after] = proof
