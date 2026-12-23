"""Additional optimistic bounds on the selected side. No training or causal scores."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
from recount66 import ALL, check, read


def two_classes(cells, left, right, cap_left, cap_right):
    """Relax all constraints except the two exclusion budgets.

    State (a,b) tracks spent exclusions for left and right. A nondecision
    can always keep both labels without cost, so no other option dominates it.
    """
    tab={(0,0):0}
    for cell in cells.values():
        l,r=cell[left],cell[right]
        if not (l or r):
            continue
        out=tab.copy()
        for (a,b),score in tab.items():
            if b+r<=cap_right:
                out[a,b+r]=max(out.get((a,b+r),0),score+l)
            if a+l<=cap_left:
                out[a+l,b]=max(out.get((a+l,b),0),score+r)
        tab=out
    return max(tab.values())


def compute():
    hist=defaultdict(lambda:defaultdict(Counter))
    for side,groups,_,feature,q,handler,_,_ in read('full'):
        if side!='selected':
            continue
        members,sensors,short,old=feature
        plain=tuple(sorted(t[:3] for t in members))
        for name,value in [('docs_sensors',(plain,sensors)),('grant',(members,sensors)),
                           ('grant_history',feature),
                           ('perfect_assignment',(feature,q=='q0')),
                           ('perfect_work',(feature,handler)),
                           ('both',(feature,q=='q0',handler))]:
            hist[name][value][q]+=1
            if 'clean_none' in groups:
                hist['clean_'+name][value][q]+=1
    out={}
    for name,cells in hist.items():
        total=Counter()
        for cell in cells.values():
            total.update(cell)
        need=sum((4*total[q]+4)//5 for q in ALL)
        hit=sum(max(c.values()) for c in cells.values())
        # Within each cell at most one class can be correct if the answer is unique.
        # Every non-singleton scores zero hits. Construct a witness with a fixed tie break.
        chosen=Counter()
        for c in cells.values():
            best=max(ALL,key=lambda q:c[q])
            chosen[best]+=c[best]
        check(sum(chosen.values())==hit)
        pair_cap={}
        restricted={}
        for left,right in [('q0','q3'),('q0','q5'),('q1','q3'),('q2','q3'),('q4','q5')]:
            pair_cap[left+'_'+right]=sum(max(c[left],c[right]) for c in cells.values())
            if name.startswith('clean_'):
                limit=two_classes(cells,left,right,total[left]//20,total[right]//20)
                check(limit<=pair_cap[left+'_'+right])
                restricted[left+'_'+right]=limit
        n=sum(total.values())
        check(total==Counter({q:(5 if q=='q0' else 2)*(24 if name.startswith('clean_') else 384)
                              for q in ALL}))
        out[name]=dict(n=n,cells=len(cells),correct_at_most=hit,necessary=need,
                       deficit=max(0,need-hit),pairs=pair_cap,limited_pairs=restricted)
        if name.endswith('both'):
            check(hit==n)
    return out


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    result=compute()
    f=Path(__file__).with_suffix('.json')
    if sys.argv[1:]:
        with f.open('xb') as handle:
            handle.write((json.dumps(result,sort_keys=True,indent=2)+'\n').encode())
    check(result==json.loads(f.read_bytes()))
    for name,row in result.items():
        print(name,row['cells'],row['correct_at_most'],row['necessary'],row['deficit'],
              *row['pairs'].values(),'restricted',*row['limited_pairs'].values())
