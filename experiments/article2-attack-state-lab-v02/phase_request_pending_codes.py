"""Queue closed response records until the next intake on their own lineage.

Only a trusted ordered caller may advance this queue. A version change
requires a new queue. It never waits and never revises an issued estimate.
"""
from phase_request_history import key
from phase_request_status_pair import _valid


class PendingCodes:
    def __init__(self,scope):
        self.scope = scope
        self.last = -1
        self._closed = set()
        self._seen = set()
        self._waiting = {}
        self._open = None
        self.valid = True

    def _stop(self):
        self.valid = False
        self._waiting.clear()
        self._open = None
        return None

    def begin(self,at,keys):
        """Return only earlier groups ending at an actually observed key."""
        if (not self.valid or self._open is not None or type(at) is not int
                or at<=self.last or type(keys) is not tuple or not 1<=len(keys)<=4096
                or any(not key(k) or k in self._closed for k in keys)):
            return self._stop()
        self.last = at
        self._open = keys
        return tuple(v for k in dict.fromkeys(keys) for v in self._waiting.pop(k,()))

    def finish(self,records,*,verified):
        if (not self.valid or verified is not True or self._open is None
                or type(records) is not tuple or len(records)!=len(self._open)
                or len(self._seen)+len(records)>65536):
            return self._stop()
        moved,children,groups = {},set(),{}
        for k,r in zip(self._open,records,strict=True):
            if (not _valid(r) or r.scope!=self.scope or r.before!=k or r.arrived!=self.last
                    or r.request in self._seen or r.after in self._closed):
                return self._stop()
            self._seen.add(r.request)
            groups.setdefault(k,[]).append(r)
            if r.after!=k:
                if k in moved or r.after in children or r.after in self._waiting:
                    return self._stop()
                moved[k] = r.after
                children.add(r.after)
        visited = 0
        for start in groups.keys()-children:
            k = start
            batch = []
            while k in groups:
                visited+=1
                batch.extend(groups[k])
                if k not in moved:
                    break
                k = moved[k]
            self._waiting[k] = tuple(batch)
        if visited!=len(groups):
            return self._stop()
        self._closed.update(moved)
        self._open = None
        return True
