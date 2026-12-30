"""Reproduce the record-level gate of the cautious variant in message 43."""
from pathlib import Path
import sys
import json
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import zlib
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from peer337 import replay, check, c, z, cap, digest


def batch(name):
    fac=c.fac()
    versions=dict(VOPSN=fac[c.BASE],evidence=fac['evidence'])
    fixed=json.loads(c.F.read_bytes())[Path(name).stem]
    result=defaultdict(Counter)
    for i,rec in enumerate(json.loads(zlib.decompress((c.OLD/name).read_bytes()))):
        rows=rec['rows']
        if len(set(r[6] for r in rows))!=6:
            continue
        masks=defaultdict(lambda:bytearray(len(rows)))
        for role in ('legit','agent'):
            ids=[j for j,x in enumerate(rows) if x[5]==role]
            for j,answers in zip(ids,replay([rows[h] for h in ids],versions),strict=True):
                for v,m in answers.items():
                    masks[v][j]=m
        for v,m in masks.items():
            if v!='both':
                check(m==cap.unpack(fixed[str(i)][c.BASE if v=='VOPSN' else v]))
            check(min(m)>0)
            good=True
            for q in range(6):
                a=[x for x,y in zip(m,rows,strict=True) if y[6]==q]
                ex=sum(not x&(1<<q) for x in a)
                ok=a.count(1<<q)
                good &= 5*ok>=4*len(a) and 20*ex<=len(a)
                result[v].update(n=len(a),correct=ok,excluded=ex)
            result[v].update(passed=good,full=1)
    return dict(result)


if __name__=='__main__':
    seal=json.loads(c.SEAL.read_bytes())
    check(digest(c.F)==seal['forecasts'] and c.pins()==seal['code'])
    with ProcessPoolExecutor(max_workers=3) as pool:
        parts=list(pool.map(batch,z.c.ZIPS))
    t=defaultdict(Counter)
    for r in parts:
        for v,m in r.items():
            t[v].update(m)
    path=HERE/'peer_full337.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(t,indent=2,sort_keys=True)+'\n')
    check(json.loads(path.read_bytes())==t)
    print(dict(t))
