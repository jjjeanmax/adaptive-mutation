"""Sample the local, pinned receiver before first use of a read result.

The executor owns the entire slot and must use the exact sampled handle.
A route discrepancy is not proof of an attack. No action authorization.
"""
from typing import NamedTuple
from phase_request_history import ALL, key
from phase_request_once import Work, AtUse, valid


class Check(NamedTuple):
    relation: str = 'unknown'
    phases: int = ALL
    forecast: str = 'missing'


def compatible(mask,relation):
    # A legitimate delivery mistake is also possible on a conflicting route.
    if type(mask) is not int or not 1<=mask<=ALL or relation not in ('match','conflict'):
        return ALL
    return 3 if mask==2 else mask


class Receiver:
    """One local work item. No equality supplied by an untrusted handle."""

    def __init__(self, work, ordered, expected, handles):
        if (not valid(work) or not key(expected) or type(handles) is not dict
                or expected not in handles or not all(key(k) for k in handles)
                or any(x is None for x in handles.values())
                or len({id(x) for x in handles.values()})!=len(handles)):
            raise ValueError('bad enrollment')
        self._use = AtUse(work,ordered)
        self._expected = expected
        self._handles = tuple(handles.items())
        self._closed = False

    def close(self):
        self._closed = True
        self._use.close()
        self._handles = ()

    def sample(self,work,handle,packet,ready,received):
        if self._closed:
            return Check(forecast='closed')
        if (not valid(work) or work!=self._use.work or type(ready) is not int
                or type(received) is not int or not self._use.opened<ready<=received):
            self.close()
            return Check(forecast='unbound')
        actual = next((name for name,x in self._handles if x is handle),None)
        v = self._use.sample(packet,ready,received)
        self.close()
        if actual is None:
            return Check(forecast='unbound')
        relation = 'match' if actual==self._expected else 'conflict'
        return Check(relation,compatible(v.phases,relation),v.reason)
