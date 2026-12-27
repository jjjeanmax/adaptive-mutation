"""Passive numerical work that can migrate between equivalent local threads.

An immutable intake record carries the input identity. The selected response
stays local to the registrar until the thread holding that object consumes it.
Both threads must have the same scope. No authorization decisions are made.
"""
from threading import Lock

from phase_request_history import key
from phase_request_task_intake import UNKNOWN
from phase_request_worker_history import GroupHistory, Receiver, Call


class Entries:
    """One-use counter choices for a single session. No object serialization."""
    def __init__(self):
        self._lock = Lock()
        self._pending = {}
        self._seen = set()

    def register(self, call, pair):
        if (type(call) is not Call or not key(call.token) or type(pair) is not tuple
                or len(pair)!=2 or not all(type(v) is int and 1<=v<=63 for v in pair)):
            raise ValueError('invalid intake')
        with self._lock:
            if call.token in self._seen:
                raise ValueError('duplicate intake')
            self._seen.add(call.token)
            self._pending[call.token] = (call, pair)

    def consume(self, token, call):
        if not key(token):
            return UNKNOWN
        with self._lock:
            item = self._pending.pop(token, None)
        if item is None or item[0] is not call:
            return UNKNOWN
        return item[1]

    def empty(self):
        with self._lock:
            return not self._pending


class PortableHistory:
    """Single registering thread and local consumers with a group barrier.

    No worker index, route claim or result of the current group at issue.
    All claims remain transport metadata outside the registration object.
    """
    def __init__(self, model):
        self.history = GroupHistory()
        self.entries = Entries()
        self.lanes = {k:Receiver(k,model) for k in (-1,0,1)}

    def issue(self, at, calls, receipts):
        items = self.history.issue(at,calls,receipts)
        for item in items:
            source = self.lanes[item.claimed]
            source.post(item)
            token = item.call.token
            self.entries.register(item.call,source.choose(token,item))
        return items

    def close(self, results):
        if not self.entries.empty():
            raise ValueError('group still in use')
        self.history.close(results)
