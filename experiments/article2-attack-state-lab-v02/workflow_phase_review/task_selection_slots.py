"""Shadow-only local prediction with immutable, separately registered inputs."""
from dataclasses import dataclass
from .task_selection import winners, validate, check_policy, SelectionPolicy


@dataclass(frozen=True, slots=True, eq=False)
class Ranking:
    lines: tuple
    intervals: tuple

    def __post_init__(self):
        if type(self.intervals) is not tuple or not 1<=len(self.intervals)<=128:
            raise ValueError("invalid cells")
        for i,p in enumerate(self.intervals):
            if (type(p) is not tuple or len(p)!=2 or
                    any(type(v) is not int or abs(v)>2**63 for v in p) or p[0]>p[1] or
                    (i and p[0]!=self.intervals[i-1][1]+1)):
                raise ValueError("invalid cell partition")
        validate(self.lines,self.intervals[0][0],self.intervals[-1][1])


@dataclass(frozen=True, slots=True, eq=False)
class Arguments:
    policy: SelectionPolicy
    pairs: tuple
    second_kind: int

    def __init__(self,policy,pairs):
        check_policy(policy,())
        if type(pairs) is not tuple or not 2<=len(pairs)<=64:
            raise ValueError("unregistered candidates")
        mask=0
        for i,p in enumerate(pairs):
            if (type(p) is not tuple or len(p)!=2 or any(type(x) is not int for x in p)
                    or p[0] not in policy.objects or p[0]==p[1]):
                raise ValueError("untyped operand")
            if p[1] in policy.rights:
                mask|=1<<i
            elif p[1] not in policy.objects:
                raise ValueError("untyped target")
        object.__setattr__(self,"policy",policy)
        object.__setattr__(self,"pairs",pairs)
        object.__setattr__(self,"second_kind",mask)


def slots(r,cell):
    return sum(1<<j for j in winners(r.lines,*r.intervals[cell]))


@dataclass(frozen=True, slots=True, eq=False)
class Roster:
    ranking: Ranking
    masks: tuple

    def __init__(self,ranking):
        if type(ranking) is not Ranking:
            raise ValueError("unknown ranking")
        object.__setattr__(self,"ranking",ranking)
        object.__setattr__(self,"masks",tuple(slots(ranking,i)
                                              for i in range(len(ranking.intervals))))


class Resolve:
    """One local decision. Caller binds the live operand object and measurement.

    The same argument object must be consumed by the application, not a stale
    reconstruction of its name or version. There is no remote authentication here.
    """
    __slots__=("job","table","mask")

    def __init__(self,job,table):
        if job is None or type(table) is not Roster:
            raise ValueError("missing binding")
        self.job,self.table,self.mask=job,table,None

    def submit(self,job,ranking,args,cell,context):
        if self.mask is not None:
            raise ValueError("one prediction per job")
        if (self.job is not job or type(ranking) is not Ranking or type(args) is not Arguments
                or len(args.pairs)!=len(ranking.lines) or type(cell) is not int
                or not 0<=cell<len(ranking.intervals)
                or (context is not None and (type(context) is not int or context not in (0,1)))):
            self.mask=63
            return
        selected=(self.table.masks[cell] if ranking is self.table.ranking
                  else slots(ranking,cell))
        a=args.second_kind
        kinds=(4 if selected&a else 0)|(2 if selected&~a else 0)
        self.mask=1 if context==0 else kinds if context==1 else 1|kinds
