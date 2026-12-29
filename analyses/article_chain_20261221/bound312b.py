"""What can postprocessing the fixed q1 outputs achieve on the enlarged inputs?"""
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import check312b as a
from check312b import HERE, x, c


def direct(calls, ids, t, lane, visible):
    # Independent clean-history definition by direct prefix restriction.
    prior = [[(s,m,f,status,ids[i]) for i,(s,k,m,f,status,*_) in enumerate(calls)
              if k==u and s<t] for u in (lane,1-lane)]
    own, peer = prior
    ok = lambda p: bool(p) and p[0][1]==0 and p[0][2]<t and p[0][3]==200
    one = len(own)==1 and ok(own)
    two = one and ok(peer)
    same = two and own[0][4] is not None and own[0][4]==peer[0][4]
    x.check(tuple(visible)==(one,two,same))


def keys(r,ids,selected):
    p = a.PairPrefix()
    lanes = [x.Dispatch(),x.Dispatch()]
    for e,j in x.queries(r,'clean'):
        if not e[2]:
            continue
        flags = a.emit(p,e,None if j is None else ids[j])
        f = x.step(lanes,e)
        if j is None or j not in selected:
            continue
        t,lane,k,m,*_ = e
        x.check(m==0)
        direct(r['calls'],ids,t,lane,flags)
        yield (None if f is None else tuple(f),tuple(flags)),selected[j]


def evaluate(root):
    controls = json.loads((HERE/'routine308b.json').read_bytes())
    normal = Counter()
    for r,ids,checks in a.local_calls(controls,False):
        selected = {i:0 for i,v in enumerate(r['calls']) if v[:2] in checks}
        normal.update(key for key,_ in keys(r,ids,selected))
    x.check(normal.total()==96)
    trace = c.path('r06','clean')
    x.check(x.sha(trace)==json.loads((HERE/'pins308.json').read_bytes())[trace.name])
    data = trace.read_bytes()
    outputs = c.FMT.iter_unpack(zlib.decompress(data[32:]))
    digest = c.sha256()
    pos = Counter()
    accepted = Counter()
    for r,ids in a.prepared(root,'r06'):
        selected = {}
        seen = set()
        for e,j in x.queries(r,'clean'):
            digest.update(c.WIRE.pack(*e))
            _,code,_,_,_ = next(outputs)
            if j is not None:
                q,h = r['calls'][j][6:8]
                if q==1 and h>0 and h not in seen:
                    seen.add(h)
                    selected[j] = code
        for key,code in keys(r,ids,selected):
            pos[key] += 1
            accepted[key] += int(code==1)
    x.check(next(outputs,None) is None and data[:32]==digest.digest())
    x.check((pos.total(),accepted.total())==(879,821))
    overlap = set(normal)&set(pos)
    budget = normal.total()//20
    # If even one bucket cannot be kept this simplification must be revised.
    x.check(all(normal[k]>budget for k in overlap))
    same = sum(pos[k] for k in overlap)
    lost = sum(accepted[k] for k in overlap)
    empty = sum(n for k,n in pos.items() if k[0] is None)
    projected = Counter()
    for k,n in pos.items():
        projected[k[0]] += n
    baseline_overlap = sum(projected[k] for k in {v[0] for v in normal})
    rows = sorted([k[0][0],list(k[1]),normal[k],pos[k],accepted[k]] for k in normal)
    return dict(rows=rows,q0_budget=budget,first=pos.total(),accepted=accepted.total(),
                old_overlap=baseline_overlap,new_overlap=same,removed=lost,
                fixed_max=accepted.total()-lost,nonempty_oracle_max=pos.total()-empty-same,
                need=(pos.total()*4+4)//5)


if __name__=='__main__':
    result = evaluate(Path(sys.argv[1]))
    x.save(HERE/'bound312b.json',result)
    print(result)
