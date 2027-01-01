"""Extrema are componentwise. Numerator and denominator need not be co-attainable."""
from bisect import bisect_right
from collections import Counter
import json
import zlib

from capture440 import c, MODES, ARMS, require, sequence, seal_digest

METRICS = ('n','available','bound','union','miss_bound','miss_union',
           'margin_bound','margin_union','safety_bound','safety_union')
LABELS = ('all','routine','unresolved')+tuple(f'q{i}' for i in range(6))+tuple(
    f'first_q{i}' for i in range(6))
OFF = {k:i*len(METRICS) for i,k in enumerate(LABELS)}
LEN = len(METRICS)*len(LABELS)


def update(x,targets,v):
    y = x.copy()
    for key in targets:
        i = OFF[key]
        for j,d in enumerate(v,i):
            y[j] += d
    return y


def insert(dest,key,pair):
    if key in dest:
        a,b = dest[key]
        lo,hi = pair
        dest[key] = (list(map(min,a,lo)),list(map(max,b,hi)))
    else:
        dest[key] = pair


def bounds(row,transitions):
    events = sequence(row)
    truth, end = row['truth'],row['observation_end_s']
    stamps = [s['time_s'] for s in truth]
    refs = c.ref.compatibility(c.ref.direct(row),row['clients'])
    sizes = Counter(s['state'] for s in truth[1:] if s['time_s']<end)
    zero = [0]*LEN
    # The number of transitions is fixed. Which admit any call can vary.
    for q in range(6):
        i = OFF[f'first_q{q}']
        zero[i] = zero[i+8] = zero[i+9] = sizes[q]
        zero[i+6] = zero[i+7] = -4*sizes[q]
    paths = {(0,-1):(zero,zero)}
    for (t,index,e),(predictions,edges) in zip(events,transitions,strict=True):
        group = {}
        for src,j,dst in edges:
            group.setdefault(src,[]).append((j,dst))
        scored = index is not None and t<end
        if scored:
            z = bisect_right(stamps,t)-1
            require(z>=0)
            unknown = refs[index][0] not in c.ref.ACTORS
        new = {}
        for (src,last),interval in paths.items():
            for j,dst in group.get(src,()):
                if not scored:
                    insert(new,(dst,last),interval)
                    continue
                q = truth[z]['state'] if j else 0
                x,y = predictions[src]
                a = predictions[src][j]
                require(0<a<=63)
                u = x|y
                bit = 1<<q
                h,k = int(a==bit),int(u==bit)
                m,n = int(not a&bit),int(not u&bit)
                d = (1,1,h,k,m,n,5*h-4,5*k-4,1-20*m,1-20*n)
                tags = ['all',f'q{q}']
                if unknown:
                    tags.append('unresolved')
                if not j:
                    tags.append('routine')
                first = j and z>0 and z!=last and t<stamps[z]+.25
                lo,hi = interval
                left = update(lo,tags,d)
                right = left if lo is hi else update(hi,tags,d)
                if first:
                    v = (0,1,h,k,m,n,5*h,5*k,-20*m,-20*n)
                    hits = [f'first_q{q}']
                    left = update(left,hits,v)
                    right = left if lo is hi else update(right,hits,v)
                insert(new,(dst,z if j else last),(left,right))
        require(new)
        paths = new
    root = {}
    for pair in paths.values():
        insert(root,0,pair)
    return root[0]


def render(pairs):
    return {tag:{m:[a[i],b[i]] for i,m in enumerate(METRICS,OFF[tag])}
            for tag in LABELS for a,b in (pairs,)}


def score(records,pins,smoke):
    source = c.inputs(False)
    totals = {}
    for (name,data),pin in zip(records,pins,strict=True):
        src,_,row,rec = next(source)
        frames = json.loads(zlib.decompress(data))
        require(src==name and seal_digest(frames)==pin)
        for mode,transitions in zip(MODES,frames,strict=True):
            block = bounds(row,transitions)
            require(block[0][0]==block[1][0]==len(c.calls(row)))
            for key in ('total',name):
                a = totals.setdefault(key,{}).setdefault(mode,[[0]*LEN,[0]*LEN])
                for i in (0,1):
                    a[i] = list(map(int.__add__,a[i],block[i]))
    if not smoke:
        require(next(source,None) is None)
    return {key:{mode:render(x) for mode,x in data.items()} for key,data in totals.items()}
