"""Passive two-group consistency check before reporting q0.

A previous estimate is not an independent authorization. It can only widen
the current set. Use one instance per serialized source. The upstream
observer must validate the closure before the history can advance.
"""
from typing import NamedTuple

from phase_request_catalog import Confirmed
from phase_request_history import ALL, key
from phase_request_series import Link


class Vote(NamedTuple):
    raw: int
    supported: int
    unanimous: int


class QuietHistory:
    def __init__(self):
        self.last = {}
        self.open = None
        self.valid = True

    def stop(self):
        self.valid = False
        self.open = None
        self.last.clear()
        return False

    def begin(self, names, masks):
        if (not self.valid or self.open is not None or type(names) is not tuple
                or type(masks) is not bytes or not 1<=len(names)==len(masks)<=4096):
            self.stop()
            raise ValueError('bad group')
        pending, answers = {}, []
        for pair,m in zip(names,masks,strict=True):
            if (type(pair) is not tuple or len(pair)!=2 or not all(map(key,pair))
                    or not 1<=m<=ALL or pair[0] in pending):
                self.stop()
                raise ValueError('bad row')
            request, name = pair
            supported, unanimous = self.last.get(name,(False,False))
            # Retain the unfiltered mask as history. Never use a filtered
            # result to satisfy its own precondition on the next step.
            pending[request] = (name,m)
            answers.append(Vote(m,ALL if m==1 and not supported else m,
                                ALL if m==1 and not unanimous else m))
        self.open = pending
        return tuple(answers)

    def close(self, links, *, verified):
        if (verified is not True or not self.valid or self.open is None
                or type(links) is not tuple or len(links)!=len(self.open)):
            return self.stop()
        groups, changes, children = {}, {}, set()
        for link in links:
            if (type(link) is not Link or not key(link.after) or not key(link.request)
                    or link.request not in self.open):
                return self.stop()
            old, m = self.open.pop(link.request)
            groups.setdefault(old,[]).append(m)
            if old!=link.after:
                if old in changes or link.after in children or link.after in self.last:
                    return self.stop()
                changes[old] = link.after
                children.add(link.after)
        self.open = None
        # A simultaneous chain retires every intermediate name. All raw
        # answers along that chain belong to one previous timestamp.
        visited = 0
        for name in groups.keys()-children:
            masks = []
            while name in groups:
                self.last.pop(name,None)
                masks.extend(groups[name])
                visited += 1
                if name not in changes:
                    break
                name = changes[name]
            supported = 1 in masks and all(v&1 for v in masks)
            self.last[name] = supported, all(v==1 for v in masks)
        if visited!=len(groups):
            return self.stop()
        return True


class Cautious(Confirmed):
    """Only 'supported' is used on the live path. No change to masked input."""
    def __init__(self,*args):
        super().__init__(*args)
        self.quiet = QuietHistory()

    def _stop(self):
        self.quiet.stop()
        return super()._stop()

    def submit(self,tick,wire,observed,gen,first,n):
        payload = super().submit(tick,wire,observed,gen,first,n)
        if not self.valid:
            return bytes([ALL])*len(payload)
        names = tuple((x.query.request,x.query.before) for x in observed)
        try:
            return bytes(v.supported for v in self.quiet.begin(names,payload))
        except ValueError:
            self._stop()
            return bytes([ALL])*len(payload)

    def commit(self,links,receipts):
        if not super().commit(links,receipts):
            return self._stop()
        return self.quiet.close(links,verified=True) or self._stop()
