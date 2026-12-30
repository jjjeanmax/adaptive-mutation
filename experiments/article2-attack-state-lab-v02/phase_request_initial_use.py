"""Passive reacquisition of the observation history within ONE serial lane.

No reconstruction of a receipt. A later client/server match only attests
use of the same key. A returned server-issued anonymous key is a distinct
signal requiring a complete prefix, single holder and no shared aliases.
Neither signal establishes identity, completion, intent or access rights.
"""
from phase_request_arrival import Call, Result, Seen, key
from phase_request_handler_history import CATALOG, DESCRIBE, UNMAPPED
from phase_request_outcome_history import Note


def reading(call, result, witness, source):
    return (type(call) is Call and key(call.token) and key(call.before)
            and type(call.method) is str and call.method=='GET'
            and type(call.kind) is int and call.kind in (DESCRIBE,CATALOG,UNMAPPED)
            and type(call.service) is int and call.service>=0
            and type(result) is Result and key(result.token) and key(result.after)
            and result.token==call.token and result.after==call.before
            and type(result.status) is int and result.status in (200,401,404,409)
            and result.joined is False and witness is None and source is False)


class InitialUse:
    """One initial key, permanently closed upon a tie, change or rotation."""
    def __init__(self, mode):
        if mode not in ('positive','matched','returned','both'):
            raise ValueError('history mode')
        self.returned = mode in ('returned','both')
        self.later = mode!='returned'
        self.negative = mode in ('matched','both')
        self.open = True
        self.first = self.previous = None
        self.reason = None

    def close(self, at, call, result, witness, source):
        if not self.open:
            return
        if (type(at) is not int or at<0 or type(call) is not Call
                or type(result) is not Result or self.previous is not None
                or not reading(call,result,witness,source)):
            self.open = False
            return
        if self.first is None:
            self.first = at,call
        elif call.before!=self.first[1].before or at<=self.first[0]:
            self.open = False
            return
        self.previous = at,call,result.status

    def accept(self, at, q, gate, seen, notes, notice, change):
        if not self.open:
            return False
        if self.first is None:
            if notice is not None or change is not None or seen or notes:
                self.open = False
            return False
        start,origin = self.first
        if (type(q) is not Call or not key(q.token) or not key(q.before)
                or q.before!=origin.before or notice is not None or change is not None
                or not self.previous or type(at) is not int or at<=self.previous[0]
                or type(gate) is not tuple or len(gate)!=4 or gate[3] is not False
                or gate[1:3]!=(origin.token,start) or type(seen) is not tuple
                or type(notes) is not tuple or len(seen)!=len(notes) or len(seen)>1):
            self.open = False
            return False
        t,prev,status = self.previous
        self.previous = None
        if q.token in (origin.token,prev.token):
            self.open = False
            return False
        if not seen:
            if self.returned and t==start and origin.kind==DESCRIBE and status==200:
                self.reason = 'returned'
                self.open = False
                return True
            return False
        self.open = False
        s,n = seen[0],notes[0]
        if (self.later and start<t and (status==200 or self.negative)
                and type(s) is Seen and type(n) is Note
                and s.token==n.token==prev.token and s.after==n.before==n.after==q.before
                and n.ok is (status==200) and type(s.stamp) is int
                and type(n.returned) is int and type(n.received) is int
                and t<=n.returned<=n.received==s.stamp<at):
            self.reason = 'accepted' if status==200 else 'denied'
            return True
        return False
