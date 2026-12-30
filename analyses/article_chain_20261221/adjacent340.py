"""Passive two-line experiment. Unknown answers are never grounds for action."""
from collections import deque
from repeat340 import Repeat, fork_open, ALL


class Adjacent(Repeat):
    """Serve the undamaged line using copies. The real queue stays frozen."""
    def _project(self, event, subtype):
        mask = 0
        for source in self.tracks:
            try:
                view = fork_open(source)
            except (TypeError, ValueError, AttributeError, KeyError, OverflowError):
                return ALL
            for j,(e,kind,auth,ordinary) in enumerate(self.wait):
                if j:
                    view.issue(e,subtype=kind)
                view.finish(e[1].token,authorizations=auth,ordinary=ordinary)
                if view.stop_all:
                    return ALL
            val = view.issue(event,subtype=subtype)
            if (view.stop_all or view.unbound is not None or not view.pending
                    or view.pending[0] in view.failed
                    or type(val) is not int or not 1<=val<=ALL):
                return ALL
            mask |= val
        return mask

    def issue(self,e,*,subtype=None,snapshots=None):
        mask = super().issue(e,subtype=subtype,snapshots=snapshots)
        if self.reason or not self.wait:
            return mask
        return self._project(e,subtype)


class Four(Adjacent):
    """Evaluate every retained history independently through one queued closure."""
    def __init__(self,factory):
        super().__init__(factory)
        self.factory = factory

    def finish(self,token,*,authorizations=None,ordinary=None):
        extra = self.lost>=4 and self._lost(authorizations,ordinary)
        super().finish(token,authorizations=authorizations,ordinary=ordinary)
        if extra:
            self.stop('fifth')

    def _resolve(self,at,snapshots):
        self._consistent(at,snapshots)
        while self.wait and not self.reason:
            front = self.wait[0]
            key = front[0][1].token
            lost = self._lost(*front[2:])
            children = []
            keyset = {key:self.seen[key]} if lost else {}
            for source in self.tracks:
                group = Repeat(self.factory)
                group.tracks = [source]
                group.wait = deque([front])
                group._resolve(at,keyset)
                if group.reason:
                    return self.stop(group.reason)
                if group.wait:
                    # All branches see identical records. Incomplete evidence
                    # returns before any branch performs a closure.
                    if children:
                        return self.stop('divergent readiness')
                    return
                children.extend(group.tracks)
            if len(children) > 81:
                return self.stop('branches')
            lanes = [x for t in children for x in t.mail]
            if len(set(lanes))!=len(lanes):
                return self.stop('alias')
            self.ambiguous += int(len(children)>len(self.tracks))
            self.tracks = children
            self.peak = max(self.peak,len(children))
            if lost:
                self.seen.pop(key)
                self.joined += 1
            self.wait.popleft()
            if self.wait:
                self._observe(*self.wait[0][:2])
