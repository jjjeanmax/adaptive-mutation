"""Paired rescoring of 336B/C including changes relative to the closer baseline."""
from collections import Counter
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture336c as c
from capture336c import cap,check
from score334 import metadata


def verify_stages(line,answer,starts):
    counts = Counter()
    seen = set()
    for (tick,q,_),m in zip(line,answer,strict=True):
        counts['n']+=1
        counts['correct']+=int(m==1<<q)
        counts['excluded']+=int(not m&(1<<q))
        if q and m==1<<q and tick < 12*(starts[q-1]+250):
            seen.add(q)
    counts['early']+=len(seen)
    return counts


def audit():
    for src in (c.b,c):
        seal = json.loads(src.SEAL.read_bytes())
        check(src.digest(src.F)==seal['forecasts'] and src.pins()==seal['code'])
    b = json.loads(c.b.F.read_bytes())
    d = json.loads(c.F.read_bytes())
    result = {}
    varied = Counter()
    first = Counter()
    detail = Counter()
    diffs = Counter()
    for key,pair,bounds in c.replays():
        group = key.split('/')[0]
        if group=='varied':
            _,name,offset = key.split('/')
            row = b['varied'][name]
            for drop in (0,1):
                r = row[offset+'/'+str(drop)]
                for i,line in enumerate(pair):
                    a,p = (cap.unpack(r[k][i]) for k in ('chain',c.BASE))
                    for k,answers in (('chain',a),('base',p)):
                        t = verify_stages(line,answers,bounds)
                        for field,n in t.items():
                            varied[f'{drop}/{k}/{field}']+=n
                    for j,((t,q,_),m,x) in enumerate(zip(line,a,p,strict=True)):
                        if x!=m:
                            detail[f'{drop}/q{q}/{x}->{m}']+=1
            first[str(next(i for i,(_,q,_) in enumerate(pair[1]) if q==2))]+=1
        for mode in range(4):
            rows = d['schedules'][key+'/'+str(mode)]
            for lane,(line,r) in enumerate(zip(pair,rows,strict=True)):
                a,p = (cap.unpack(r[k][0]) for k in ('service','catalog'))
                if mode==1 and lane==1:
                    check(all(a[i]==63 for i,(_,q,_) in enumerate(line) if q==1))
                for j,((t,q,_),m,x) in enumerate(zip(line,a,p,strict=True)):
                    if m!=x:
                        check(x==63 and q==0)
                        diffs[f'{group}/{m}']+=1
                        if not m&1:
                            diffs[f'{group}/exclude/{name if group=="varied" else "-"}']+=1
    result.update(varied=varied,first_open=first,changes=detail,versus_catalog=diffs)
    counts = Counter()
    for i,(ref,edges,_,views) in enumerate(metadata(c.ROOT)):
        for mode in range(4):
            rows = d['records'][f'{i}/{mode}']
            a,p = (cap.unpack(rows[k][0]) for k in ('service','catalog'))
            for j,(m,x) in enumerate(zip(a,p,strict=True)):
                if x!=m:
                    check(ref[j][2]=='legit' and x==63 and all(y[j]==0 for y in views.values()))
                    counts[str(m)]+=1
    result['archive_versus_catalog'] = counts
    return result


if __name__=='__main__':
    data = audit()
    path = HERE/'audit336c.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(data,indent=2,sort_keys=True)+'\n')
    check(json.loads(path.read_bytes())==data)
    print(data['changes'],data['archive_versus_catalog'])
