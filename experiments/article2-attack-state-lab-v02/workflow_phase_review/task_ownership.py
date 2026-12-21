"""Operation ownership shared by local task consumers over a session lifetime."""
from threading import Lock


class OperationOwners:
    """Keep ambiguous tokens unusable even after either task advances or ends.

    Both calls run under the caller's task lock. Sample its local time under
    the registry lock as well, so a concurrent registration cannot fall between
    the sample and the ownership check. No clocks are compared across tasks.
    """

    def __init__(self):
        self._lock = Lock()
        self._owners = {}

    def register(self, key, token, read_time):
        with self._lock:
            start = read_time()
            if token is not None:
                # Entity, session and epoch define the namespace. The full
                # owner includes resource, clock domain and task identifier.
                identity = (*key[:3], token)
                if self._owners.setdefault(identity, key) != key:
                    self._owners[identity] = None
            return start

    def check(self, key, token, read_time):
        with self._lock:
            now = read_time()
            if token is None:
                return now, 'missing_operation_id'
            if self._owners.get((*key[:3], token)) != key:
                return now, 'operation_conflict'
            return now, None
