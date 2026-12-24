"""Where the slow-profile exclusions persist on the measured snapshot clocks."""
from bisect import bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
import stale117 as a
import snap120 as z

NAMES=('agree','renew','ten','full10')


def cell():
    return dict(n=0,all=Counter(),first_250=Counter(),later=Counter(),wrong_later=Counter(),
                changed=Counter(),missing=Counter())


def account(v,ref,use,answer):
    ts,qs=ref
    j=bisect_right(ts,use)-1
    kind,period,_=a.classify(ref,use,answer)
    long=ts[j]<=use-a.DUE
    z.require(not long or period in ('stable','absent'),'stale indication')
    v['n']+=1
    v['all'][kind]+=1
    v['later' if long else 'first_250'][kind]+=1
    if kind=='wrong':
        v['changed'][period]+=1
        if long:
            v['wrong_later'][str(answer[2])]+=1
    if kind!='correct':
        v['missing']['late' if long else 'early']+=1


def analyze(folder,mode):
    group,meta=z.checked(folder,mode)
    clock=z.read(mode+'120_snaptrace')
    saved=z.read(mode+'120_snap')
    z.require(meta==z.read(mode+'120_result')['meta'] and len(group)==len(clock['runs'])
              and saved['trace']==z.m.sha(z.HERE/(mode+'120_snaptrace.json')),'clock binding')
    cells={name:[cell() for q in range(6)] for name in NAMES}
    seen=set()
    for (row,answers,raw),times,loss in zip(group,clock['runs'],z.masks()):
        if row['profile']!='slower_agent':
            continue
        seen.add(row['run_id'])
        (_,calls,_),_,_,_=z.process(row,answers,raw,loss,times)
        ref=z.stats.reference(row)
        for k in NAMES:
            visible=a.visible([(cut,at,q) for cut,at,_,_,q in calls[k]],a.GRID)
            for use,answer in zip(a.GRID,visible,strict=True):
                q=ref[1][bisect_right(ref[0],use)-1]
                account(cells[k][q],ref,use,answer)
    z.require(len(seen)==72,'coverage')
    for k,data in cells.items():
        tables=saved['results'][k]['grid']['cells']
        for q,v in enumerate(data):
            known=sum((Counter(c) for p,j,_,c in tables if p=='slower_agent' and j==q),Counter())
            z.require(known==v['all']==v['first_250']+v['later'] and v['n']==known.total()
                      and v['changed'].total()==known['wrong']
                      and v['wrong_later'].total()==v['later']['wrong']
                      and v['missing'].total()==v['n']-known['correct'],'phase mismatch')
    return dict(retrospective=True,profile='slower_agent',streams=len(seen),trace=saved['trace'],data=cells)


if __name__=='__main__':
    root,mode,*args=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=analyze(Path(root),mode)
    z.stats.write(mode+'120_residual',result,args)
    print(mode,[(q,v['all']['wrong'],v['later']['wrong']) for q,v in enumerate(result['data']['ten'])])
