"""Passive experiment 311B. Preserve incomplete-history provenance across sites."""
import phase_request_denial_classes as prior


class LineHistory(prior.DenialClasses):
    def __init__(self, *, complete_start=True):
        if type(complete_start) is not bool:
            raise TypeError("complete_start must be boolean")
        super().__init__()
        self.unknown = not complete_start
        self.lost = {}
        self.current_lost = False

    def clear(self):
        super().clear()
        self.lost.clear()
        self.unknown = True
        self.current_lost = False

    def issue(self, mask, at, q, receipts=(), *, changed=False, subtype=None):
        line = getattr(q, 'before', None)
        chain = self.hist.get(line) if type(line) is str else None
        last = chain[-1][0] if chain else None
        result = super().issue(mask,at,q,receipts,changed=changed,subtype=subtype)
        if self.stopped:
            return result
        _,_,_,_,tied = self.current
        self.current_lost = self.lost.pop(line,self.unknown) or tied or (
            last is not None and not 0 < at-last <= prior.GAP)
        return result

    def close(self, result, witness=None, *, verified=False):
        if self.stopped or self.current is None:
            super().close(result,witness,verified=verified)
            return
        q,op,chain,_,tied = self.current
        lost = self.current_lost
        full = len(chain) == prior.DEPTH
        super().close(result,witness,verified=verified)
        if self.stopped:
            return
        key = result.after
        if op=='O' and key in self.bound:
            # This opening consumes the old prefix. A new prefix starts here.
            if lost or self.bound[key].flags & prior.MISSING:
                del self.bound[key]
            self.lost[key] = False
        else:
            self.lost[key] = lost or full or tied or key!=q.before
