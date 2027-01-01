"""One passive service-side estimate per strictly serial, bound worker.

Operation comes from the actual service handler. The caller must enforce
single-use route binding and issue a retirement proof only after closing
admission and draining all work. No authorization or action is performed.
"""
from threading import Lock

from phase_request_exclusions import Stream
from phase_request_graph402 import _check_code
from phase_service_recovery426 import _valid, verb


class Observer:
    """Bounded state per worker, with a high-water mark across jobs."""
    def __init__(self,source,calibration):
        self._parameters = source,calibration
        self._lock = Lock()
        self._current = {}
        self._cursor = {}
        self._rank = {}
        self._pending = {}
        self._visible = {}

    def begin(self,key):
        _valid(key,0)
        lane,version = key
        with self._lock:
            if version<=self._current.get(lane,0) or lane in self._pending:
                raise ValueError('stale or overlapping generation')
            self._cursor[lane] = Stream(*self._parameters)
            self._current[lane] = version
            self._rank[lane] = 0
            self._visible.pop(lane,None)

    def _active(self,key,rank):
        _valid(key,rank)
        lane,version = key
        if (self._current.get(lane)!=version or lane not in self._cursor
                or self._rank[lane]!=rank):
            raise ValueError('inactive or out-of-order call')
        return lane

    def issue(self,key,rank,op):
        method = verb(op)
        with self._lock:
            lane = self._active(key,rank)
            if lane in self._pending:
                raise ValueError('unfinished request')
            mask = self._cursor[lane].issue(rank,method,op)
            self._pending[lane] = rank
            self._visible[lane] = key,rank,mask
            return mask

    def finish(self,key,rank,code):
        _check_code(code)
        with self._lock:
            lane = self._active(key,rank)
            if self._pending.get(lane)!=rank:
                raise ValueError('unmatched response')
            self._cursor[lane].finish(code)
            self._rank[lane] += 1
            del self._pending[lane]

    def retire(self,key,*,drained):
        """Withdrawal is distinct from a new prediction of normal activity."""
        _valid(key,0)
        lane,version = key
        with self._lock:
            if (drained is not True or self._current.get(lane)!=version
                    or lane in self._pending or lane not in self._cursor):
                return False
            del self._cursor[lane]
            self._visible.pop(lane,None)
            return True

    def snapshot(self):
        with self._lock:
            return tuple(sorted(self._visible.values()))
