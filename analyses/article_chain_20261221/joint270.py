"""Retrospective control: exchange the three lists, keep local launch clocks."""
from collections import Counter
import json
from pathlib import Path
import sys
import predict270a as plan
from score270a import compare, read, HERE, check, digest, OUTCOMES


def audit():
    stamp,pairs=plan.freeze()
    check(plan.pack(stamp)==(HERE/'forecasts270a.json').read_bytes())
    raw=(HERE/'outcomes270a.json').read_bytes()
    check(digest(raw)==OUTCOMES)
    completed={k:v['observed'] for k,v in json.loads(raw)['rows'].items()}
    rows={r['task']:r for r in json.loads((HERE/'worker270a.json').read_bytes())['rows']}
    assigned=read('allocation196')
    observed=Counter()
    fixed=Counter()
    for i,j,left,right in pairs:
        changed=[]
        late=False
        for own,other in ((i,j),(j,i)):
            a,b=rows[own],rows[other]
            g=a['group']
            check(g==b['group'])
            t,_,_,actual=plan.attach(a,assigned[g][own])
            _,x,y,l=plan.attach(b,assigned[g][other])
            alt=l._replace(task=t,recorded=actual.recorded)
            z=plan.reconcile(t,x._replace(task=t),y._replace(task=t),alt,at=a['first'])[2]
            check(not z.available)
            late |= l.recorded>=a['first']
            changed.append(z.conditional)
        c,d=completed[i],completed[j]
        n=plan.ARMS.index('swap_all')
        status=compare(c,d,set(left[n][1]),set(right[n][1]))
        outcome=compare(c,d,*changed)
        observed[status]+=1
        fixed[outcome]+=1
        check(status==('unknown' if late else outcome))
    check(observed==json.loads((HERE/'score270a.json').read_bytes())['methods']['32']['swap_all']['all'])
    return dict(observed=observed,local_clocks=fixed,
                source=digest(Path(__file__).read_bytes()),delivery=None,phase=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    result=audit()
    print(result)
    plan.write('joint270',result,len(sys.argv)==2)
