"""Two anonymous passive prefix histories. Association here is only a feature."""
from bisect import bisect_left, bisect_right
from collections import Counter
from statistics import median

MS = 1_000_000
STEP = 50*MS
DELAY = 10*MS
LIMIT = 5*MS
KEEP = 2_000*MS
DUE = 250*MS
UNKNOWN = 6


def check(ok):
    if not ok:
        raise ValueError('bad lane prefix')


def category(status):
    return 0 if 200 <= status < 300 else 1 if status in (401,403) else 2 if status == 404 else 3


def link(http, replies):
    """Match only isolated edges in the visible local bipartite graph."""
    stamps = [r[0] for r in http]
    chosen, counts = {}, Counter()
    for slot, lane in enumerate(replies):
        for j, (time, status) in enumerate(lane):
            start = bisect_left(stamps, time-LIMIT)
            stop = bisect_right(stamps, time)
            options = [i for i in range(start, stop) if http[i][1] == status]
            counts.update(options)
            if len(options) == 1:
                chosen[slot,j] = options[0]
    return {k:http[i][2:] for k,i in chosen.items() if counts[i]==1}


def feats(slot, lane, links, t):
    if not lane or lane[-1][0] <= t-DUE:
        return None
    status, pairs = [], []
    for j,(stamp,code) in enumerate(lane):
        method, ref = links.get((slot,j),(-1,None))
        status.append((stamp,category(code)))
        pairs.append((stamp,method,ref))
    timing, extra = [], []
    for span in (50,200,600,2000):
        first = bisect_left(lane, (t-span*MS,))
        batch = status[first:]
        tagged = pairs[first:]
        gaps = [(b[0]-a[0])//MS for a,b in zip(batch,batch[1:])]
        timing += [len(batch),sum(g<25 for g in gaps),sum(g>=25 for g in gaps)]
        timing.extend(sum(j==k for _,j in batch) for k in range(4))
        for method in (0,1):
            seen = [(u,o) for u,m,o in tagged if m==method]
            extra += [len(seen),len({o for u,o in seen}),
                      (t-seen[-1][0])//MS if seen else -1]
        objects = [o for u,m,o in tagged if o is not None]
        extra += [sum(a==b for a,b in zip(objects,objects[1:])),
                  sum(o==objects[-1] for o in objects) if objects else 0]
    gaps = [(b[0]-a[0])//MS for a,b in zip(lane,lane[1:])]
    pauses = [g for g in gaps if g>=25][-8:]
    age = (t-lane[-1][0])//MS
    rate = int(median(pauses)) if pauses else 0
    timing += [age, rate, age*10//rate if rate else -1]
    recent = [(j,s) for j,s in enumerate(status)][-10:][::-1]
    for k in range(10):
        if k >= len(recent):
            timing += [-1,-1]
            extra += [-1,-1,-1]
            continue
        j, (_,c) = recent[k]
        timing += [c,gaps[j-1] if j>0 else -1]
        _,m,obj = pairs[j]
        prev = [u for u,k,o in pairs[:j] if o == obj] if obj is not None else []
        extra += [m,len(prev) if obj is not None else -1,
                  (pairs[j][0]-prev[-1])//MS if prev else -1]
    return timing, timing+extra


class Lanes:
    """One instance per verified session with two stable opaque client slots."""
    def __init__(self):
        self.cut = 0
        self.http = []
        self.lanes = [[],[]]
        self.valid = True

    def update(self, cut, http, clients, available=True):
        check(self.valid)
        self.valid = False
        check(type(available) is bool and type(cut) is int
              and cut == (self.cut+STEP if self.cut else 4*STEP))
        check(type(http) is list and type(clients) is list and len(clients)==2)
        for k, records in enumerate([http,*clients]):
            check(type(records) is list)
            prior = self.cut
            for r in records:
                check(type(r) is list and len(r)==(4 if not k else 2)
                      and all(type(v) is int for v in r)
                      and r[0]>=0 and 100<=r[1]<600)
                if not k:
                    check(r[2] in (0,1,2) and r[3]>=0)
                delivery = r[0]+(DELAY if k else 0)
                check(prior <= delivery < cut)
                prior = delivery
        self.cut = cut
        if not available:
            self.http, self.lanes = [], [[],[]]
            self.valid = True
            return [None,None]
        self.http = [r for r in self.http+list(map(tuple,http)) if r[0]>=cut-KEEP-LIMIT]
        self.lanes = [[r for r in old+list(map(tuple,batch)) if r[0]>=cut-KEEP]
                      for old,batch in zip(self.lanes,clients,strict=True)]
        edges = link(self.http,self.lanes)
        result = [feats(i,lane,edges,cut) for i,lane in enumerate(self.lanes)]
        self.valid = True
        return result
