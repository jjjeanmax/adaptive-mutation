"""One-shot synchronous read by a passive local consumer on the owner thread.

The caller supplies the currently active invocation separately, with the
original clock reading from the owner. Never keep a returned mask as a
decision for a later operation. No automatic action is exposed.
"""
from time import perf_counter_ns
from phase_request_history import ALL, LIMIT, query_ok
from phase_request_ready import PreparedObserver, Answer


class Receipt:
    __slots__ = ('_owner','_version','_call','_start','_issued','_answer')

    def __init__(self,owner,version,tick,call,current,start,*,live):
        self._owner = owner
        self._version = version
        self._call = call
        self._start = start
        self._answer = (owner.decide(tick,call,current,live=live,version=version)
                        if type(owner) is PreparedObserver else Answer())
        self._issued = perf_counter_ns()

    def close(self):
        self._owner = None

    def take(self,owner,current,start,*,live):
        bound = self._owner
        self.close()
        now = perf_counter_ns()
        if not (type(bound) is PreparedObserver and bound is owner and owner.valid
                and self._version is not None and self._version is owner.version
                and live is True and query_ok(current) and query_ok(self._call)
                and current==self._call and owner.pending.get(current.request) is self._call
                and type(self._start) is type(start) is type(self._issued) is type(now) is int
                and 0<=self._start==start<=self._issued<=now<start+LIMIT):
            return ALL
        answer = self._answer
        if not (type(answer) is Answer and answer.reason!='invalid'
                and type(answer.phases) is int and 0<answer.phases<=ALL):
            return ALL
        return answer.phases if perf_counter_ns()<start+LIMIT else ALL
