"""Empirical ceiling for the two initial states from the visible operation.

The operation and its method are known. Prior history is empty. Enumerate
all deterministic assignments of a singleton or abstention, counting every
error against its true phase's limit. No use of order, source or timing.
"""
from collections import Counter
import itertools
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture353d as c
from capture353d import h,verify


def run():
    data=c.OUT.read_bytes()
    seal=json.loads(c.SEAL.read_bytes())
    verify(c.digest(data)==seal['sha256'] and c.pins()==seal['inputs'])
    estimates={i:lines for i,mode,lines in json.loads(zlib.decompress(data)) if mode=='full'}
    rows=[]
    for i,group in h.plans():
        for lane,sequence in enumerate(group):
            op,_,q=sequence[0]
            verify(q in (0,1))
            rows.append((op,q,estimates[i][lane][0][0]))
    counts=Counter(q for op,q,w in rows)
    verify(counts=={0:16,1:16})
    kinds=sorted(set(op for op,q,w in rows))
    cells={a:[sum(op==a and q==b for op,q,w in rows) for b in (0,1)] for a in kinds}
    # Any ambiguous answer can be widened to all phases without losing
    # a correct singleton or increasing exclusions.
    limit=[counts[q]//20 for q in (0,1)]
    best=0
    feasible=0
    all_masks=0
    for assigned in itertools.product((0,1,None),repeat=len(kinds)):
        rule=dict(zip(kinds,assigned))
        right=sum(rule[op]==q for op,q,w in rows)
        wrong=[sum(q==b and rule[op]==1-b for op,q,w in rows) for b in (0,1)]
        best=max(best,right)
        if all(x<=y for x,y in zip(wrong,limit)):
            feasible=max(feasible,right)
        all_masks+=1
    verify(best==sum(max(v) for v in cells.values()))
    achieved=[sum(q==b and w==1<<b for op,q,w in rows) for b in (0,1)]
    excluded=[sum(q==b and not w&(1<<b) for op,q,w in rows) for b in (0,1)]
    verify(sum(achieved)==feasible and not any(excluded))
    return dict(n=len(rows),cells=cells,rules=all_masks,unrestricted=best,limited=feasible,
                per_phase_limit=limit,correct=achieved,excluded=excluded)


if __name__=='__main__':
    result=run()
    c.save(HERE/'bound353.json',(json.dumps(result,sort_keys=True,indent=2)+'\n').encode())
    print(result)
