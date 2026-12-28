"""Prespecified pointwise and shared control clocks for 49 loss variants."""
from collections import Counter,defaultdict
from base64 import b64decode
import json
from pathlib import Path
from statistics import median
import sys
import zlib

import live276d as trial
import score276c as earlier
from score276c import a,t,HERE,check,previous,reference,groups,strata,bounds,LIMIT,gate

DEST=HERE/'score276d.json'
LOCK='2877c5151ff0c41ae349f2801450dfa2e4db44a490c54e3baf4c95a68a1c124a'


def limits():
    held=json.loads(zlib.decompress(b64decode(trial.prev.DEST.read_bytes())))
    check(a.c.digest(trial.prev.DEST)==earlier.LOCK)
    groups=defaultdict(list)
    for i,mode,size,prior,_,cuts in previous.batches():
        if size!=4096 or i not in trial.FULL:
            continue
        key=f'{i}/{mode}/{size}'
        rows=trial.prev.unpack(held['runs'][key])
        groups[i].append([min(LIMIT,cut,*other[:4],*x[:4])
                          for x,other,cut in zip(rows,prior,cuts,strict=True)])
    check(set(groups)==set(trial.FULL) and all(len(v)==2 for v in groups.values()))
    return {i:[min(g) for g in zip(*pair,strict=True)] for i,pair in groups.items()}


def evaluate(x,y,prior,shared):
    c1,c2,c3,c4,start,issued,got,begin,end,ready,closed,mask,used,failed=x
    tight=min(c1,c2,c3,c4,prior,ready)
    common=min(shared,ready)
    check(common<=tight and tight<=LIMIT)
    correct=bool(not failed and mask==y)
    ok=correct and used==y and issued<got
    return Counter(n=1,failed=failed,correct=int(correct),excluded=int(not y&mask),
                   used_excluded=int(not y&used),lost_receipt=int(correct and issued==got),
                   strict=int(ok and end<tight),common=int(ok and end<common),
                   late=int(ok and end>=tight),common_late=int(ok and end>=common),
                   expired=int(correct and used!=y and issued<got),
                   slower=int(ready>max(c1,c2,c3,c4)))


def score(root):
    check(a.c.digest(trial.DEST)==LOCK)
    doc=json.loads(zlib.decompress(b64decode(trial.DEST.read_bytes().strip(),validate=True)))
    check(doc['pins']==trial.pins() and doc['clock_unit_ns']==100)
    check(doc['corporate'] is doc['original_delivery'] is None)
    reference_limits=limits()
    table=defaultdict(lambda:defaultdict(Counter))
    summary=defaultdict(Counter)
    passes=defaultdict(Counter)
    costs={}
    failures=[]
    cells={}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        if i not in trial.FULL:
            continue
        refs=reference(rec)
        first=groups(refs)[1]
        rows={m:list(trial.unpack(doc['runs'].pop(f'{i}/{m}'))) for m in trial.MODES}
        prior=reference_limits[i]
        common=[min(p,*(min(x[:4]) for x in group))
                for p,group in zip(prior,zip(*rows.values(),strict=True),strict=True)]
        for m,events in rows.items():
            name=f'{i}/{m}'
            group=[Counter() for q in range(6)]
            current=[]
            added=[]
            for j,(x,v,p,c) in enumerate(zip(events,refs,prior,common,strict=True)):
                q=v[3]
                cell=evaluate(x,1<<q,p,c)
                group[q].update(cell)
                current.append(cell)
                table[m]['all'].update(cell)
                if j in first:
                    table[m]['first'].update(cell)
                added.append(2*x[9]-x[2]-x[3])
            costs[name]=median(added)/2
            check(all(group))
            cells[name]=group
            for (q,_,_),(left,right) in strata(refs,'inside').items():
                if q==3 and left and right:
                    for stage in ('correct','strict','common'):
                        table[m]['pair_'+stage].update(bounds(*([bool(current[j][stage]) for j in side]
                                                            for side in (left,right))))
            for stage in ('correct','strict','common'):
                passed=all(gate(c,stage) for c in group)
                passes[m][stage]+=int(passed)
                for q,v in enumerate(group):
                    if not gate(v,stage):
                        failures.append(dict(i=i,mode=m,phase=q,stage=stage,n=v['n'],
                                             actual=v[stage],need=v['n']-v['n']//5,
                                             excluded=max(v['excluded'],v['used_excluded'])))
    check(not doc['runs'] and len(cells)==196)
    for m,counts in passes.items():
        check(table[m]['all']['n']==2311)
        for stage,n in counts.items():
            for kind in ('all',m.partition('/')[0]):
                summary[kind].update({stage+'_runs':n,stage+'_sets':int(n==4)})
    return dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),modes=table,passes=passes,
                summary=summary,cells=cells,errors=failures,median_cost_ns=costs,
                corporate=None,original_delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
