"""Cross-check a delayed outcome against a closed operation's format.

Diagnostic for a fixed service schema. A change of serializer invalidates the
table. A status and a format are not independent evidence of task purpose.
"""
from phase_request_arrival import Arrival
from phase_request_completion_set import KINDS
from phase_request_two_lines import METHOD
from phase_request_handler_history import COUNT
from phase_request_worker_history import operation
from phase_request_outcome_history import EvidenceArrival


class CheckedHistory(EvidenceArrival):
    """Apply client/format agreement only in history at a later clock tick.

    source is one of: neither (secondary only), client, format, agreement.
    Return the original Arrival fields. No expansion by unobserved values.
    """
    _predict = Arrival._predict

    def __init__(self,model,rules,*,source='agreement',use_kind=True):
        super().__init__(model,forward=True)
        if source not in ('neither','client','format','agreement') or type(use_kind) is not bool:
            raise ValueError('history mode')
        self.source = source
        self.use_kind = use_kind
        self.rules = dict(rules)
        for (verb,size),(ok,kind) in self.rules.items():
            if (not operation(verb,0,kind) or type(size) is not int or size<0
                    or type(ok) is not bool or kind and kind not in KINDS[METHOD[verb]]):
                raise ValueError('format rule')
        self._widths = {}
        self._fields = [{},{}]

    def close(self,result,witness=None,*,size=None):
        call = self.pending
        proof = super().close(result,witness)
        if (not self.broken and call is not None and type(size) is int and size>=0):
            self._widths[call.token] = self.rules.get((call.method,size))
        return proof

    def _commit(self):
        super()._commit()
        for lane,slots in enumerate(self._slots):
            fields = {}
            for j,slot in enumerate(slots):
                if slot.token in self._fields[lane]:
                    fields[slot.token] = self._fields[lane][slot.token]
                elif not slot.original:
                    fields[slot.token] = (self.tracker.past[lane][j][2],
                                          self._widths.get(slot.token))
            self._fields[lane] = fields
        self._widths.clear()

    def _open(self,at,q,receipts,notice):
        super()._open(at,q,receipts,notice)
        t = self.tracker
        for lane,slots in enumerate(self._slots):
            if not self._histories[lane] or not self._fields[lane]:
                continue
            rows = list(t.past[lane])
            for j,slot in enumerate(slots):
                if slot.original:
                    continue
                code,info = self._fields[lane][slot.token]
                seen = slot.reports if slot.reports in (1,2) else 0
                mark = kind = 0
                if self.source=='client':
                    mark = seen
                elif self.source!='neither' and info is not None:
                    ok,possible = info
                    supported = 1 if ok else 2
                    if self.source=='format' or seen==supported:
                        mark = supported
                        if self.use_kind and not code%COUNT:
                            kind = possible
                rows[j] = rows[j][0],mark,code+kind
            self._histories[lane] = t.past[lane] = tuple(rows)


def fallback(current,prior,kind,*,only_expanded=False):
    """A prespecified control on masked calls. Never use a label to break ties."""
    if kind:
        return current
    if not only_expanded or (prior.bit_count()==1 and current!=prior and
                             current&prior==prior):
        return prior
    return current
