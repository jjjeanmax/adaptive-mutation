"""Passive q0 transition guard. No authorization data or actor labels."""
from typing import NamedTuple

from phase_request_quiet import QuietHistory, Cautious, ALL


class ConflictVote(NamedTuple):
    raw: int
    supported: int   # no incompatible result in the preceding group
    explicit: int    # no incompatible singleton in the preceding group


class ConflictHistory:
    """Track only contradictions, separately for both projections.

    A missing previous group is neutral. Project 'compatible' to 1 and
    'contradiction' to 2 for the validated group reducer. Its unanimous
    coordinate now means that every earlier answer was compatible.
    """
    def __init__(self):
        self.any_conflict = QuietHistory()
        self.explicit_conflict = QuietHistory()

    @property
    def valid(self):
        return self.any_conflict.valid and self.explicit_conflict.valid

    def stop(self):
        self.any_conflict.stop()
        self.explicit_conflict.stop()
        return False

    def begin(self,names,masks):
        if type(masks) is not bytes or any(not 1<=v<=ALL for v in masks):
            self.stop()
            raise ValueError('bad masks')
        try:
            self.any_conflict.begin(names,bytes(1 if v&1 else 2 for v in masks))
            self.explicit_conflict.begin(names,bytes(
                1 if v&1 or v.bit_count()!=1 else 2 for v in masks))
        except ValueError:
            self.stop()
            raise
        def gated(h,name,m):
            return ALL if m==1 and not h.last.get(name,(True,True))[1] else m
        return tuple(ConflictVote(m,gated(self.any_conflict,k,m),
                                  gated(self.explicit_conflict,k,m))
                     for (_,k),m in zip(names,masks,strict=True))

    def close(self,links,*,verified):
        if (not self.any_conflict.close(links,verified=verified)
                or not self.explicit_conflict.close(links,verified=verified)):
            return self.stop()
        return True


class ConflictGuard(Cautious):
    """Use the 'any conflict' projection for live passive replay."""
    def __init__(self,*args):
        super().__init__(*args)
        self.quiet = ConflictHistory()
