"""Post hoc comparison on the same IDs in all three pacing projections.

The published predictions cannot change. Require identical masks and line
choices to the snapshot before joining to the original reference.
"""
from pathlib import Path
import sys
import json
from collections import Counter

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from score366c import (a, require, cases, forecast, verify_or_write, selected,
                       labelled, tracks, schedule, ARMS)

MODES = ('observed','separate','equal')


def comparison(out):
    refs=selected()
    seeds={k:i for i,k in enumerate(sorted(refs))}
    totals=Counter()
    for rec in cases():
        key=rec['run_id']
        lines,missing=tracks(rec)
        if len(lines)!=2:
            continue
        truth,pairs=labelled(rec,refs[key],lines)
        keep=set.intersection(*(schedule(lines,m,seeds[key])[1] for m in MODES))
        pairs=[(j,k) for j,k in pairs if j in keep and k in keep]
        totals.update(records=1,n=len(keep),pairs=len(pairs))
        results={}
        for m in MODES:
            for n,name in enumerate(ARMS):
                pref=m+'/'+name+'/'
                right=set()
                for i in keep:
                    lane,q,tags=truth[i]
                    mask,guess=out[key][m][i][n]
                    if guess==lane and mask==1<<q:
                        right.add(i)
                    if not mask & (1<<q):
                        totals[pref+'excluded']+=1
                totals[pref+'joint']+=len(right)
                totals[pref+'both']+=sum(j in right and k in right for j,k in pairs)
                results[m,name]=right
            old,new=results[m,'strict'],results[m,'product']
            totals[m+'/records_won']+=int(len(new)>len(old))
            totals[m+'/records_lost']+=int(len(new)<len(old))
        base=results['observed','product']
        for m in MODES[1:]:
            alt=results[m,'product']
            totals[m+'/gained']+=len(alt-base)
            totals[m+'/lost']+=len(base-alt)
            totals[m+'/records_drop']+=int(len(alt)<len(base))
    require(totals['records']==30)
    for m in MODES[1:]:
        require(totals['observed/product/joint']+totals[m+'/gained']-totals[m+'/lost']==totals[m+'/product/joint'])
    return totals


if __name__=='__main__':
    out,seal=forecast()
    require(a.encode(json.loads((HERE/'seal366c.json').read_bytes()))==a.encode(seal))
    result=dict(seal=seal['sha256'],comparison=comparison(out))
    verify_or_write('overlap366c.json',result)
    print(result['comparison'])
