"""Passive serial-task diagnostic. The key must already have been granted.

Successful service use is not proof of receipt by the client. Never supplies
authorization or a purpose. No reuse across tasks or at coincident ticks.
"""
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, DESCRIBE
from phase_request_outcome_history import Note


def record_read(group,at):
    if len(group)!=1:
        return None
    call,result,grant,_,source = group[0]
    if (type(call) is not Call or call.method!='GET' or type(call.kind) is not int
            or call.kind not in (CATALOG,DESCRIBE)
            or type(call.service) is not int or call.service<0
            or type(result) is not Result or result.token!=call.token
            or result.after!=call.before or type(result.status) is not int
            or result.status!=200 or result.joined is not False
            or grant is not None or source is not False):
        return None
    return at,call


def observed(previous,origin,service,at,current,seen,notes):
    if (previous is None or type(at) is not int or type(origin) is not int
            or type(service) is not int or service<0 or type(current) is not Call
            or type(seen) is not tuple or type(notes) is not tuple
            or len(seen)!=1 or len(notes)!=1):
        return False
    t,call = previous
    s,n = seen[0],notes[0]
    return (type(t) is int and 0<=origin<t<at and type(call) is Call
            and call.method=='GET' and type(call.kind) is int
            and call.kind in (CATALOG,DESCRIBE) and type(call.service) is int
            and call.service==service and call.before==current.before
            and call.token!=current.token and type(s) is Seen and type(n) is Note
            and n.ok is True and s.token==n.token==call.token
            and s.after==n.before==n.after==call.before and type(s.stamp) is int
            and type(n.returned) is int and type(n.received) is int
            and t<=n.returned<=n.received==s.stamp<at)
