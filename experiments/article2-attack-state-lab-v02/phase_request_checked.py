"""Checked public path for the service-aware observer, with optional CPython read.

The original 143 and 143B measurement implementations remain reproducible.
Use a fresh state, the same serialized owner, and an independent active call.
"""
from time import perf_counter_ns
from phase_request_history import ALL, LIMIT, Query
from phase_request_switch import Switches
from phase_request_ready import PreparedObserver

try:
    from _phase_inline import read as _read
except ModuleNotFoundError as e:
    if e.name!='_phase_inline':
        raise
    _read = Switches.read


def receive(state,version,tick,q,current,start,live,recipient,active,opened,still_live,
            service,actual_service):
    if type(state) is not Switches or type(state.owner) is not PreparedObserver:
        return ALL
    owner = state.owner
    if not (type(q) is Query and type(q.before) is str and type(state.history) is dict):
        state.valid = False
        return ALL
    sid = q.before
    known = sid in owner.partial.binding.known
    # Retired keys are rejected by the underlying observer too. Reject both
    # omissions and invented history before dereferencing a cached answer.
    prior = state.history.get(sid)
    if (known!=(sid in owner._views) or known!=(sid in state.history) or
        (known and not (type(prior) is tuple and len(prior)==2 and
                        type(prior[0]) is int and prior[0]>=0 and
                        type(prior[1]) is int and 0<=prior[1]<=4))):
        state.valid = False
        return ALL
    value = _read(state,version,tick,q,current,start,live,recipient,active,opened,
                  still_live,service,actual_service)
    if value==ALL or not (type(start) is int and start<=perf_counter_ns()<start+LIMIT):
        return ALL
    return value
