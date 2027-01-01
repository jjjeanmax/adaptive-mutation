"""Only after a seal. Independent reference reconstruction, margins and bounds."""
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache

from capture438b import ARMS, MODES, c, load, require

TAGS = ('n','strict','phase','unique','wrong','excluded','joint_excluded','changed',
        'changed_right','changed_excluded','new_wrong','added','gain','lost',
        'ideal_phase','ideal_line','available','clean','earlier')
PHASES = range(6)


@lru_cache(maxsize=32768)
def measure(key):
    lane, bit, values = key
    raw = []
    for pair in values:
        x, y = pair[lane], pair[1-lane]
        require(0 < (x|y) < 64)
        # ideal_phase keeps the chosen lines, ideal_line uses the known correct
        # line if it is still supported. This cannot recover a discarded mask.
        raw.append((x == bit and not y, (x|y)==bit, not (x and y),
                    not x, not ((x|y)&bit), not (x&bit),
                    pair != values[0], bool(x and not y), x == bit))
    return raw


def stats(key, twin=None, earlier=False):
    a = measure(key)
    b = measure(twin) if twin is not None else a
    records = []
    for x, y in zip(a,b,strict=True):
        strict, phase, unique, ip, il = (x[t] and y[t] for t in (0,1,2,7,8))
        wrong, excluded, joint, changed = (x[t] or y[t] for t in (3,4,5,6))
        ref = a[0][0] and b[0][0]
        records.append((1,strict,phase,unique,wrong,excluded,joint,changed,
                        changed and strict,changed and excluded,
                        wrong and not (a[0][3] or b[0][3]),
                        excluded and not (a[0][4] or b[0][4]),
                        strict and not ref,ref and not strict,ip,il,1,
                        strict and not earlier,earlier))
    return records


def increment(dst, tag, batch, n=1):
    for arm, scores in zip(ARMS, batch, strict=True):
        target = dst[tag][arm]
        for field, score in zip(TAGS,scores,strict=True):
            target[field] += n*int(score)


class Bound:
    """Upper bound for a deterministic swap-equivariant function of a key.

    Count eligible first calls and all calls. A symmetric input cannot
    select a single line. Otherwise at most one oriented line/phase can be
    correct. Also forbid a singleton if this key by itself would exceed an
    exclusion cap for a different phase, either on all calls or on windows.
    """
    def __init__(self):
        self.pop = Counter()
        self.groups = defaultdict(Counter)
        self.windows = defaultdict(Counter)
        self.sym = Counter()

    def register(self, orient, lane, q, at_change):
        k, turn = orient
        self.pop[q] += 1
        self.groups[k][q] += 1
        if at_change:
            if turn is None:
                self.sym[q] += 1
            else:
                self.windows[k][lane^turn,q] += 1

    def summary(self, size):
        whole = Counter()
        joint = Counter()
        exposed = Counter()
        for key, counts in self.windows.items():
            bucket = self.groups[key]
            hits = Counter()
            for (_,q),count in counts.items():
                hits[q] += count
                exposed[q] += count
            for mask in range(1,32):
                active = [(q,n) for (_,q),n in counts.items() if q and mask & (1<<(q-1))]
                if not active:
                    continue
                whole[mask] += max(n for q,n in active)
                joint[mask] += max((n for q,n in active if all(
                    k==q or (20*bucket[k]<=self.pop[k] and 20*hits[k]<=size[k])
                    for k in PHASES)),default=0)
        return dict(groups=len(self.groups),active=len(self.windows),
                    symmetric=[self.sym[q] for q in PHASES],
                    oriented=[exposed[q] for q in PHASES],
                    subsets={''.join(str(q) for q in range(1,6) if mask & (1<<(q-1))):
                             [whole[mask], joint[mask]] for mask in range(1,32)})


def score(rows):
    groups = defaultdict(lambda: defaultdict(lambda: defaultdict(lambda: defaultdict(Counter))))
    bounds = {m: (Bound(),Bound()) for m in MODES}
    empty = [(1,)+(0,)*(len(TAGS)-1)]*len(ARMS)
    buckets = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
    unresolved = Counter()
    for name,row,rec,out in rows:
        links = c.ref.compatibility(c.ref.direct(row), row['clients'])
        calls = c.calls(row)
        truth, end = row['truth'], row['observation_end_s']
        times = [r['time_s'] for r in truth]
        require(set(out)==set(calls))
        first, lost = {}, set()
        tied = {}
        for i in out:
            e = calls[i]
            t = e['received_s']
            z = bisect_right(times,t)-1
            who, known = links[i]
            if who not in c.ref.ACTORS:
                lost.add(z)
                unresolved[name] += 1
                continue
            lane = c.ref.ACTORS.index(who)
            q = truth[z]['state'] if lane else 0
            r = rec['rows'][len(tied)]
            require([e['target'],e['method'],e['path'],e['status'],who,q,t]==r[:2]+r[3:]
                    and known>=t and z>=0)
            tied[i] = lane,q
            if lane and z and z not in first:
                edge = min(end, times[z]+.25, times[z+1] if z+1<len(times) else end)
                first[z] = (i if t<edge else None, z in lost)
        require(len(tied)==len(rec['rows']) and len(out)-len(tied)==rec['miss'])
        active = {i for i,_ in first.values() if i is not None}
        for col, mode in enumerate(MODES):
            dest = groups[name][mode]
            positions = buckets[name][mode]
            pairs = defaultdict(lambda: ([],[]))
            events = {}
            for i,requests in out.items():
                view, values = requests[col]
                if i not in tied:
                    for arm, (a,b) in zip(ARMS,values,strict=True):
                        dest['unbound'][arm].update(n=1, unique=int(not(a and b)),
                                                    singleton=int((a|b).bit_count()==1))
                    continue
                lane,q = tied[i]
                require(view.masks[lane])
                for limit, item in zip(bounds[mode],(None,values[0]),strict=True):
                    limit.register(view.canonical(item), lane, q, i in active)
                key = lane,1<<q,values
                events[i] = key
                positions['all'][key,None] += 1
                positions['q'+str(q)][key,None] += 1
                if not lane:
                    positions['routine'][key,None] += 1
                elif not q:
                    positions['other_q0'][key,None] += 1
                e = calls[i]
                pairs[e['target'],e['method'],e['path']][lane].append(key)
            for left,right in pairs.values():
                for twin,key in zip(left,right):
                    if key[1]!=1:
                        positions['diff'][key,twin] += 1
                        positions['diff_q'+str(key[1].bit_length()-1)][key,twin] += 1
                    else:
                        positions['same'][key,twin] += 1
            for z,t in enumerate(times):
                if z and t<end:
                    i, earlier = first.get(z,(None,False))
                    v = empty if i is None else stats(events[i],earlier=earlier)
                    for tag in ('actual','actual_q'+str(truth[z]['state'])):
                        increment(dest,tag,v)
    for name,data in buckets.items():
        for mode, tags in data.items():
            dest = groups[name][mode]
            for tag,bucket in tags.items():
                for (key,twin),n in bucket.items():
                    increment(dest,tag,stats(key,twin),n)
            for tag,arms in dest.items():
                for arm, counts in arms.items():
                    groups['total'][mode][tag][arm].update(counts)
    ceilings = {}
    for mode, (a,b) in bounds.items():
        size = [groups['total'][mode]['actual_q'+str(q)]['agree']['n'] for q in PHASES]
        ceilings[mode] = dict(recent=a.summary(size),plus_agree=b.summary(size))
    return dict(groups=groups,ceilings=ceilings,unresolved=unresolved)
