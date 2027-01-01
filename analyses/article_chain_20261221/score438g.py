"""Aggregate evaluation and sharp, per-metric bounds over compatible callers."""
from bisect import bisect_right
from collections import Counter, defaultdict

from capture438g import ARMS, MODES, cad, c, require
from score366c import labelled
from score438b import score as prior_score, ARMS as PRIOR
from bounds407 import plus

FIELDS = ('extra_hit','extra_first','new_wrong','new_exclusion','new_joint_exclusion',
          'new_wrong_first','new_exclusion_first','new_joint_exclusion_first')


def differences(pair, lane, bit, first):
    values = []
    for _, estimates in pair:
        x,y = estimates[0][::1-2*lane]
        for estimate in estimates[1:4]:
            a,b = estimate[::1-2*lane]
            require((x & a)==a and (y & b)==b and (a or b))
            right = int(a==bit and not b)-int(x==bit and not y)
            wrong = int(bool(x) and not a)
            missing = int(bool((x|y)&bit) and not (a|b)&bit)
            joint = int(bool(x&bit) and not a&bit)
            require(right>=0)
            values.extend((right,first*right,wrong,missing,joint,first*wrong,
                           first*missing,first*joint))
    return values


def bounds(row, out):
    """As in 407, considering all calls through the last returned response."""
    truth, end = row['truth'], row['observation_end_s']
    stamps = [item['time_s'] for item in truth]
    seq = [(e['received_s'],i,e['status']) for i,e in c.ref.direct(row).items()]
    seq += [(e['time_s'],None,e) for e in row['clients']]
    seq.sort(key=lambda t:t[0])
    require(all(a[0]<b[0] for a,b in zip(seq,seq[1:])))
    zero = (0,)*(6*len(FIELDS))
    states = {((None,None), -1): (zero,zero)}
    for t,i,v in seq:
        new = {}
        if i is None:
            k = c.ref.ACTORS.index(v['actor'])
            for (busy,last), interval in states.items():
                if busy[k]==v['status']:
                    free = (busy[0],None) if k else (None,busy[1])
                    plus(new,(free,last),interval)
        else:
            require((i in out)==(t<end) and type(v) is int)
            z = bisect_right(stamps,t)-1
            require(z>=0)
            for (busy,last), interval in states.items():
                for k, pending in enumerate(busy):
                    if pending is not None:
                        continue
                    wait = (busy[0],v) if k else (v,busy[1])
                    item = interval
                    if t<end:
                        q = truth[z]['state'] if k else 0
                        first = int(k and z and last!=z and t<stamps[z]+.25)
                        delta = differences(out[i], k, 1<<q, first)
                        item = tuple(tuple(map(int.__add__,u,delta)) for u in interval)
                    plus(new,(wait,z if k else last),item)
        require(0<len(new)<=65536)
        states = new
    total = {}
    for (busy,_), item in states.items():
        require(busy==(None,None))
        plus(total,0,item)
    names = [(mode,m,k) for mode in MODES for m in ARMS[1:4] for k in FIELDS]
    return zip(names,total[0][0],total[0][1],strict=True)


def intervention(batch):
    refs = cad.selected()
    totals = {s:defaultdict(lambda:defaultdict(Counter)) for s in ('observed','equal')}
    for rec,lines,forecasts in batch:
        truth,pairs = labelled(rec,refs[rec['run_id']],lines)
        common = set.intersection(*(set(shared) for out,shared in forecasts.values()))
        for mode,(out,_) in forecasts.items():
            dest = totals[mode]
            require(set(out)==set(truth))
            for ix,arm in enumerate(ARMS):
                def metric(i):
                    lane,q,_ = truth[i]
                    x,y = out[i][ix][::1-2*lane]
                    a,b = out[i][0][::1-2*lane]
                    bit = 1<<q
                    return (int(x==bit and not y), int(not x), int(not (x|y)&bit),
                            int(bool(a) and not x), int(bool((a|b)&bit) and not (x|y)&bit),
                            int(bool(a&bit) and not x&bit))
                for i in common:
                    hit,bad,ex,w,e,j = metric(i)
                    for tag in truth[i][2]:
                        dest[tag][arm].update(n=1,strict=hit,wrong=bad,excluded=ex,
                                              new_wrong=w,added=e,added_joint=j)
                for i,j in pairs:
                    if i in common and j in common:
                        h,b,e,*_ = metric(i)
                        u,v,w,*_ = metric(j)
                        for tag in ('diff','diff_q'+str(truth[j][1])):
                            dest[tag][arm].update(n=1,strict=h*u,wrong=b|v,excluded=e|w)
    return totals


def score(rows, batch):
    # Reuse the exact same five-column tabulation. The new rules additionally
    # depend on graph support, so do not import 438B's key-specific ceilings.
    tab = prior_score(rows)
    groups = tab['groups']
    for data in groups.values():
        for tags in data.values():
            for tag,arms in tags.items():
                tags[tag] = {m:arms[a] for m,a in zip(ARMS,PRIOR,strict=True)}
    limits = {mode:{m:Counter() for m in ARMS[1:4]} for mode in MODES}
    for _,row,_,out in rows:
        for (mode,arm,key),lo,hi in bounds(row,out):
            limits[mode][arm][key+'_min'] += lo
            limits[mode][arm][key+'_max'] += hi
    return dict(groups=groups,unresolved=tab['unresolved'],ranges=limits,
                cadence=intervention(batch))
