"""Passive, pre-response version of the 299B previous_kind comparison.

A caller supplies a grouped estimate and trusted events in the order required
by ConfirmedCatalog. This can only widen a set. No enforcement or training.
"""
from phase_request_confirmed_catalog import ConfirmedCatalog
from phase_request_sequence_support import ALL, symbol


class KindCheck:
    def __init__(self, kind_table):
        self.support = {}
        for op in 'DCOHJRX':
            mask = kind_table[op][0]
            if type(mask) is not int or not 1 <= mask <= ALL:
                raise ValueError('invalid phase support')
            self.support[op] = mask
        self.catalog = ConfirmedCatalog()

    @property
    def stopped(self):
        return self.catalog.stopped

    def issue(self, mask, at, call, receipts=(), *, changed=False, subtype=None):
        previous = self.catalog.issue(mask, at, call, receipts, changed=changed)
        if self.stopped:
            return mask
        op = symbol(call.kind, subtype)
        allowed = self.support.get(op, ALL)
        if mask & allowed:
            return previous.opened
        return previous.opened | allowed

    def close(self, result, witness=None, *, verified=False):
        self.catalog.close(result, witness, verified=verified)
