"""Descriptive identifiability bounds. No fitting and no generated predictions."""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tail350 as x
from tail350 import verify


def summarize(rows):
    # Each key has two nonnegative counts, for q0 and q1 respectively.
    # A singleton answer excludes every observed counterexample in that row.
    cells = defaultdict(lambda: [0, 0])
    for key, q in rows:
        cells[key][q] += 1
    n = [sum(v[i] for v in cells.values()) for i in range(2)]
    limit = [v//20 for v in n]
    # At zero reward for wide answers, {0, 1} dominates every other
    # non-singleton. Retain all achievable counts within both exclusion budgets.
    feasible = {(0, 0, 0, 0)}
    for a, b in cells.values():
        more = {(i+a, j, u, v+b) for i,j,u,v in feasible if v+b <= limit[1]}
        more.update((i, j+b, u+a, v) for i,j,u,v in feasible if u+a <= limit[0])
        feasible.update(more)
    return dict(n=n, cells=dict(sorted(cells.items())), point=sum(max(v) for v in cells.values()),
                at5=[max(f[i] for f in feasible) for i in (0,1)],
                at5_total=max(i+j for i,j,_,_ in feasible),
                possible=any(5*i>=4*n[0] and 5*j>=4*n[1] for i,j,_,_ in feasible))


def run():
    data=x.FILE.read_bytes()
    verify(sha256(data).hexdigest()==x.h.ref.read('seal350t.json')['sha256'])
    obj=json.loads(zlib.decompress(data))
    verify(obj['pins']==x.pins())
    groups=defaultdict(list)
    for (fam,mode,i,group),(tag,kind,j,answers) in zip(x.samples(),obj['rows'],strict=True):
        verify((fam,mode,i)==(tag,kind,j))
        if fam.endswith('long'):
            continue  # dependent version of the same plan
        base=fam.split('/')[0]+'/'+mode
        first=[]
        for k,line in enumerate(group):
            number=i+100 if fam=='new/plan' else i
            method,op,_=next(x.h.view(fam,mode,number,k,line))
            q=line[0][2]
            first.append((method+'/'+(op or '?'),q,answers[k][0][1]))
        verify(sorted(q for _,q,_ in first)==[0,1])
        for k,(key,q,value) in enumerate(first):
            groups[base].append((key,first[1-k][0],q,value))
    result={}
    for name,pairs in sorted(groups.items()):
        own=summarize((key,q) for key,_,q,_ in pairs)
        with_peer=summarize((key+'|'+other,q) for key,other,q,_ in pairs)
        correct=[sum(label==q and v==1<<q for _,_,label,v in pairs) for q in (0,1)]
        errors=[sum(label==q and not v & (1<<q) for _,_,label,v in pairs) for q in (0,1)]
        result[name]=dict(own=own, both=with_peer, correct=correct, excluded=errors)
    return result


if __name__=='__main__':
    verify(sys.argv[1:] in ([],['--write']))
    raw=(json.dumps(run(),sort_keys=True,indent=2)+'\n').encode()
    out=HERE/'start350.json'
    if sys.argv[1:]:
        with out.open('xb') as f:
            f.write(raw)
    verify(raw==out.read_bytes())
    print(sha256(raw).hexdigest())
