"""Independent post-collection check of delivery and consecutive operations."""
from collections import Counter
import json
from pathlib import Path
import audit294u as numeric

HERE=Path(__file__).parent
rows=json.loads((HERE/'timing295u.json').read_bytes())['rows']
scores=json.loads((HERE/'scores295u.json').read_bytes())
counts=Counter()
sequences=Counter()
for cfg,triplet in zip(numeric.design(),rows,strict=True):
    mode,n,k,planned,previous,seed,current=cfg
    for name,(jobs,observed,out,trace,source,flags) in zip(['relay','notice','poll'],triplet,strict=True):
        results=[]
        for j,phase in enumerate(['prior','current']):
            ix,actual,arrival=out[j]
            start,applied,end,left,right,total=jobs[1][j]
            check,alternatives,sample,seen,guess,issued=observed[j]
            assert check==ix and left+right==total
            P=1 if mode=='equal' or seed%2 else 2
            Q=1 if mode=='equal' else 3-P
            ref=[seed**2+8*(seed+step)**2 for step in (P,Q)]
            expected=[head+(n//8-1)*sum(y**2 for y in range(seed+2+r,seed+10+r))
                      for r,head in enumerate(ref)]
            assert left in expected and expected[0]!=expected[1]
            y=expected.index(left)
            assert y==[previous,current][j]
            assert right==expected[1-y]-seed**2 and ref==alternatives
            if j and mode in ['lost','stale'] or mode=='equal':
                assert guess==actual==-1
            else:
                assert guess==y and sample==[ix,ref[y]]
                assert actual==(y if flags is None or flags[j]==[ix,ix] else -1)
            earlier=trace.index([ix,5])<trace.index([ix,3])
            valid=actual==y and applied<issued<arrival<end and earlier and arrival-start<=250_000_000
            strict=valid and all(arrival-start<controls[j][1]-controls[j][0]
                                 for r in triplet for controls in r[0][::2])
            results.append((valid,strict))
            key=f'{mode}/{n}/{name}/{phase}'
            for metric,condition in [('confirmed',valid),('strict',strict),
                         ('late_admission',actual!=-1 and arrival>=end),
                         ('withdrawn',guess>=0 and actual==-1)]:
                counts[key,metric]+=int(condition)
        if mode=='direct':
            for m,metric in enumerate(['confirmed','strict']):
                if results[0][m] and results[1][m]:
                    sequences[n,name,metric]+=1
                    if previous!=current:
                        sequences[n,name,metric+'_change']+=1

for (key,metric),v in counts.items():
    assert scores['results'][key][metric]==v
for n in (256,65536):
    for name in ('relay','notice','poll'):
        print(n,name,{metric:sequences[n,name,metric] for metric in
                      ['confirmed','strict','confirmed_change','strict_change']})
print('checked',len(counts))
