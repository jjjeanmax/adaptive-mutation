"""Request-conditioned decisions with only earlier completed calls as features."""
from bisect import bisect_left, bisect_right
from collections import Counter

from phase_lane_links import DUE, KEEP, LIMIT, MS, Lanes, check, feats

SPAN = 100*MS


def associate(http, replies):
    """Approximate outer call based on the observed duration and service equality.

    Indices refer to the current bounded prefix, never to an archive or a role.
    A hidden parent or overlapping calls can invalidate this relation.
    """
    stamps = [r[0] for r in http]
    nested, inner = set(), set()
    for i, (stamp, code, method, _, service, duration) in enumerate(http):
        start = bisect_left(stamps, stamp-min(duration,SPAN))
        for j in range(start,i):
            t, c, m, _, svc, dt = http[j]
            if (t < stamp and svc != service and m == method and c == code
                    and t-dt >= stamp-duration):
                nested.add(i)
                inner.add(j)
    candidates, degree = {}, Counter()
    for slot,lane in enumerate(replies):
        for j,(at,code) in enumerate(lane):
            hits = [i for i in range(bisect_left(stamps,at-LIMIT),bisect_right(stamps,at))
                    if i not in inner and http[i][1] == code]
            if len(hits)==1:
                candidates[slot,j] = hits[0]
            degree.update(hits)
    return {key:(http[i][2],http[i][3],int(i in nested),http[i][0])
            for key,i in candidates.items() if degree[i]==1}


def features(slot, lane, edges, cut, *, stretch=False):
    if not lane or lane[-1][0]<=cut-DUE:
        return None
    if stretch:
        recent = []
        prev = new = cut
        for stamp,status in reversed(lane):
            dt = prev-stamp
            new -= dt + (dt//2 if dt>=25*MS else 0)
            if new<cut-KEEP:
                break
            recent.append((new,status))
            prev=stamp
        if not recent or recent[0][0]<=cut-DUE:
            return None
        offset=len(lane)-len(recent)
        lane=recent[::-1]
    else:
        offset=0
    links, history = {}, []
    for j,(stamp,status) in enumerate(lane):
        x=edges.get((slot,offset+j))
        if x is None:
            continue
        method,obj,nested,_=x
        links[slot,j]=(method,obj)
        history.append((stamp,method,nested))
    raw=feats(slot,lane,links,cut)[1]
    for span in (200,600,2000):
        local=[(m,n) for s,m,n in history if s>=cut-span*MS]
        count=Counter(local)
        raw.extend(count[m,n] for m in (0,1) for n in (0,1))
        raw.extend((sum(a!=b for a,b in zip(local,local[1:])),
                    sum(m!=k for (m,_),(k,_) in zip(local,local[1:]))))
    for j in range(1,7):
        raw.extend(history[-j][1:] if j<=len(history) else (-1,-1))
    return raw


class Context:
    """No operation being decided or its result is accepted in a prefix."""
    def __init__(self):
        self.base=Lanes()
        self.http=[]
        self.edges={}
        self.valid=True

    def update(self, cut, http, clients, available=True):
        check(self.valid)
        self.valid=False
        check(type(http) is list)
        for row in http:
            check(type(row) is list and len(row)==6 and
                  all(type(x) is int and x>=0 for x in row[4:]))
        prior=self.base.update(cut,[v[:4] for v in http],clients,available)
        self.http=([r for r in self.http+list(map(tuple,http)) if r[0]>=cut-KEEP-LIMIT-SPAN]
                   if available else [])
        self.edges=associate(self.http,self.base.lanes)
        result=[features(i,lane,self.edges,cut) for i,lane in enumerate(self.base.lanes)]
        self.valid=True
        return prior,result

    def stretched(self):
        check(self.valid)
        return [features(i,lane,self.edges,self.base.cut,stretch=True)
                for i,lane in enumerate(self.base.lanes)]
