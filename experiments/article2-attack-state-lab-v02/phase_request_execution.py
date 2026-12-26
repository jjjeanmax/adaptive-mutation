"""Execution clock for a serial, authenticated passive task observer.

A reservation carries no event-time evidence. Only a verified start invokes
the estimator. The owner pins the recipient and uses that object throughout.
No permission to act is conferred by this diagnostic.
"""
from typing import NamedTuple
from phase_request_history import ALL, Query, LIMIT, key
from phase_request_onset import Result
from phase_request_once import valid
from phase_request_receiver import compatible
from phase_request_series import Intake, Link
from phase_request_restored import Hint


class Diagnostic(NamedTuple):
    raw: Result = Result()
    relation: str = 'unknown'
    phases: int = ALL


class Execution:
    """One trusted task version, using a fresh TaskObserver for this scope."""

    def __init__(self,scope,owner):
        if (type(scope) is not tuple or len(scope)!=3 or not all(map(key,scope[:2]))
                or type(scope[2]) is not int or scope[2]<=0):
            raise ValueError('bad scope')
        self._scope = scope
        self._owner = owner
        self._used = set()
        self._open = self._plan = None
        self._last = -1
        self._valid = True

    @property
    def valid(self):
        return self._valid and self._owner.valid

    def _stop(self):
        self._plan = self._open = None
        self._valid = False
        return False

    def reserve(self,w,at,expected,handles):
        if (not self.valid or self._open or self._plan or not valid(w)
                or w[:3]!=self._scope or w.request in self._used
                or type(at) is not int or at<=self._last
                or type(handles) is not dict or not key(expected) or expected not in handles
                or any(not key(k) or v is None for k,v in handles.items())
                or len({id(v) for v in handles.values()})!=len(handles)):
            return self._stop()
        self._last = at
        self._used.add(w.request)
        self._plan = w,expected,tuple(handles.items())
        return True

    def cancel(self,w,at):
        if (not self.valid or not self._plan or not valid(w) or self._plan[0]!=w
                or type(at) is not int or at<=self._last):
            return self._stop()
        self._last,self._plan = at,None
        return True

    def start(self,w,at,actual,*,hidden=False):
        plan,self._plan = self._plan,None
        if (not self.valid or not plan or not valid(w) or w!=plan[0]
                or type(at) is not int or at<=self._last or type(hidden) is not bool):
            self._stop()
            return None
        name = next((k for k,x in plan[2] if x is actual),None)
        relation = 'unknown' if name is None else 'match' if name==plan[1] else 'conflict'
        field = (Hint(w.request,w.session,'GET',w.service) if hidden else
                 Intake(Query(w.request,w.session,w.resource,'GET'),w.service))
        choice, = self._owner.begin(at,(field,),complete=True)
        self._open = w,at,relation,choice,False
        self._last = at
        return choice.question

    def issue(self,w,at,*,reply=None):
        if (not self.valid or not self._open or not valid(w) or self._open[0]!=w
                or type(at) is not int or at<=self._last or self._open[-1]):
            self._stop()
            return Diagnostic()
        _,start,relation,choice,_ = self._open
        replies = {} if reply is None else {w.request:reply}
        raw, = self._owner.issue(at,replies,trusted=True)
        self._open = w,start,relation,choice,True
        self._last = at
        if not self.valid or at-start>=LIMIT:
            return Diagnostic()
        return Diagnostic(raw,relation,compatible(raw.candidate,relation))

    def finish(self,w,at,*,status=None):
        if (not self.valid or not self._open or not self._open[-1] or not valid(w)
                or self._open[0]!=w or type(at) is not int or at<=self._last):
            return self._stop()
        self._open = None
        self._last = at
        codes = {} if status is None else {w.request:status}
        if not self._owner.close((Link(w.request,w.session),),at,codes,verified=True):
            return self._stop()
        return True
