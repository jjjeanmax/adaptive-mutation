"""Passive two-view estimator with restricted narrowing for routine polling."""
from phase_client_history_copy import Envelope, Receiver
from phase_request_scoped_exchange import ScopedExchange
from phase_request_two_lines import ALL
from phase_routine_poll import PollHypothesis


def combine(original, copied, compatible):
    if (type(compatible) is not bool or type(original) is not int
            or type(copied) is not int or not (1 <= original <= ALL and 1 <= copied <= ALL)):
        raise ValueError('invalid phase set')
    if compatible and original & 1 and not copied & 1:
        return original | copied
    return copied


class GuardedCopy:
    """One trusted serial stream. Discard the whole session on adapter failure."""
    def __init__(self, model, rules):
        self._views = [(Receiver('opening'), ScopedExchange(model,rules), {}) for _ in range(2)]
        self._poll = PollHypothesis()
        self._tick = -1
        self._pending = None
        self.broken = False

    def begin(self, at, q, packets=(), *, notice=None, change=None):
        if self.broken:
            return ALL
        try:
            if (self._pending is not None or type(at) is not int or at < 0
                    or at < self._tick or type(packets) is not tuple
                    or (at == self._tick and packets)
                    or any(type(p) is not Envelope for p in packets)):
                raise ValueError('invalid arrival')
            compatible = self._poll.predict(at,q,2) == 3
            results = []
            for copied,(receiver,view,history) in enumerate(self._views):
                marks,notes = (),()
                if at > self._tick:
                    batch = packets if copied else tuple(Envelope(p.row,None) for p in packets)
                    marks,notes = receiver.release(at,batch)
                output = view.chain(at,q,marks,notice=notice,change=change,notes=notes,
                                    proof=history.get(q.before))
                if view.broken:
                    raise ValueError('invalid history')
                results.append(output.grouped)
            self._tick = at
            self._pending = q
            return combine(*results,compatible)
        except (ValueError,TypeError,AttributeError,KeyError):
            self.broken = True
            return ALL

    def close(self, result, witness=None, *, size=None, access_source=False):
        if self.broken:
            return
        try:
            q = self._pending
            self._poll.close(result)
            for receiver,view,history in self._views:
                receiver.close(self._tick,q,result)
                proof = view.close(result,witness,size=size,access_source=access_source)
                if view.broken:
                    raise ValueError('invalid closure')
                if q.before != result.after:
                    history.pop(q.before,None)
                    history[result.after] = proof
            self._pending = None
        except (ValueError,TypeError,AttributeError,KeyError):
            self.broken = True
