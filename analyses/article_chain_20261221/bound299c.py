"""Exact finite, empirical upper bounds. Labels are used here only for evaluation."""
from collections import Counter
from fractions import Fraction as F
import json
from pathlib import Path
import sys
import capture299 as c
from score299 import metadata, PIN
from capture299 import cap, check, HERE

CTRL = HERE/'checks299b.json'
REF = '2a042aaefc9c4d4b2f77a080dc35534a5629ff5822043384fa54e65f0767e7d0'
OUT = HERE/'bounds299c.json'
ALPHA = F(1,20)
TARGET = F(4,5)


def power(x,y):
    # x,y are nonnegative counts, the budget is expressed in null counts.
    n,m = sum(x.values()),sum(y.values())
    check(n>0 and m>0)
    free = sum(b for v,b in y.items() if not x[v])
    rates = sorted(((F(b,x[v]),x[v],b) for v,b in y.items() if x[v]),reverse=True)
    budget = ALPHA*n
    val = F(free)
    for ratio,a,b in rates:
        take = min(budget,a)
        val += ratio * take
        budget -= take
    # Dual certificate. Zero and all breakpoints of a convex linear spline.
    dual = min(r*ALPHA*n + sum(max(0,b-r*x[v]) for v,b in y.items())
               for r in {F(0),*(t[0] for t in rates)})
    check(val==dual and 0<=val<=m)
    return val/m


def features(seq, base):
    return {'history':seq,'history_base':(seq,base),'base':base}


def compute(root):
    check(cap.a.c.digest(c.DEST)==PIN and cap.a.c.digest(CTRL)==REF)
    doc = json.loads(c.DEST.read_bytes())
    obs = json.loads(CTRL.read_bytes())['traces']
    controls = {'all':[],'last':[]}
    for _,_,_,keys,rows in obs:
        for i,(key,out) in enumerate(zip(keys,rows,strict=True)):
            f = features(key,out[0])
            controls['all'].append(f)
            if i==4:
                controls['last'].append(f)
    check(len(controls['all'])==280 and len(controls['last'])==56)
    entries,stats = {},{}
    for view in c.d.PROTOCOL.VIEWS:
        for control,null in controls.items():
            for kind in null[0]:
                stats[f'{view}/{control}/{kind}'] = Counter()
    for i,(_,_,_,labels) in enumerate(metadata(root)):
        for mode in cap.MODES:
            seq = list(c.unpack(doc['archive'][f'{i}/{mode}'],doc['book']))
            for view,v in labels.items():
                if len(set(v))!=6:
                    continue
                alt = [features(k[2],row[0]) for q,(row,_,k) in zip(v,seq,strict=True) if q==3]
                t = {'q3':len(alt),'matches':sum(f['history']=='C+C+C+C+C' for f in alt)}
                for control,null in controls.items():
                    for kind in null[0]:
                        p = power(Counter(f[kind] for f in null),Counter(f[kind] for f in alt))
                        t[control+'/'+kind] = str(p)
                        z = stats[f'{view}/{control}/{kind}']
                        z.update(n=1,below=int(p<TARGET),
                                 clean_below=int(mode=='clean' and p<TARGET))
                entries[f'{i}/{mode}/{view}'] = t
    check(len(entries)==392 and all(t['n']==196 for t in stats.values()))
    return dict(cases=entries,stats=stats,
                null_matches={n:sum(x['history']=='C+C+C+C+C' for x in z)
                              for n,z in controls.items()},
                alpha=str(ALPHA),target=str(TARGET),
                pins={p.name:cap.a.c.digest(p) for p in (Path(__file__),HERE/'PLAN299C.md',
                                                         CTRL,c.DEST)})


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    doc = compute(Path(sys.argv[1]))
    print(cap.verify_or_write(OUT,doc,len(sys.argv)==3))
    print(doc['null_matches'])
    for k,row in doc['cases'].items():
        if k.endswith('/clean/primary'):
            print(k,row)
    for k,z in doc['stats'].items():
        if k.startswith('primary'):
            print(k,dict(z))
