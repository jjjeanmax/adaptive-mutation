"""Descriptive ceilings for the ledger trials. Only the predecision equality pattern is grouped."""
from collections import Counter, defaultdict
from contextlib import ExitStack
from functools import lru_cache
import json

import purpose_bound47 as previous
from ledger48 import audit, observer
from disagreement48 import run, compare, receiver_check
from reservation import monitor


def independent(cells):
    """Top-down check, serial groups with incident allowance reset on each role change."""
    entries = [(q,x,y) for q in sorted(cells) for x,y in cells[q]]
    b = {q:sum(y for x,y in table)//20 for q,table in cells.items()}
    ordinary = sum(x for _,x,y in entries)//20

    @lru_cache(None)
    def best(i,free0,freej):
        if i==len(entries):
            return 0
        q,x,y = entries[i]
        if not i or entries[i-1][0]!=q:
            freej=b[q]
        candidates=[best(i+1,free0,freej)]
        if y<=freej:
            candidates.append(x+best(i+1,free0,freej-y))
        if x<=free0:
            candidates.append(y+best(i+1,free0-x,freej))
        return max(candidates)

    return best(0,ordinary,0)


def totals(tables):
    cells = {q:[(c['q0'],c[q]) for c in table.values()] for q,table in tables.items()}
    flat = [cell for group in cells.values() for cell in group]
    n = sum(sum(c) for c in flat)
    correct = sum(max(c) for c in flat)
    limited=previous.pooled(cells)
    previous.a.check(limited==independent(cells))
    return dict(n=n, groups=len(flat), mixed=sum(x*y>0 for x,y in flat),
                forced=correct, with_limit=limited)


def extract(folder,engine):
    result=json.loads((folder.parent/'result.json').read_bytes())
    previous.a.check(result['index']==receiver_check.PINS[folder.parent.name])
    data=engine.load(folder,result['pin'],result['index'])
    with ExitStack() as stack:
        before=stack.enter_context(audit.open_db(folder/'initial.sqlite'))
        after=stack.enter_context(audit.open_db(folder/'recipient.sqlite'))
        rows=engine.reconcile(data,before,after)
    out=[]
    for i,r in enumerate(rows):
        if r['arm']!='ledger_phase':
            continue
        a,b,c=data['calls'][i*14:i*14+3]
        _,_,records,ledger=observer.view(a,b,c)
        who=a['reply']['identity']
        tick=data['issued'][2*i]['tick']
        _,keep,facts,service=monitor.check_inputs(who,records,tick)
        code,=monitor.classify(who['operation'],service)
        order,work,receipt=[v['reply']['answer'] for v in records]
        x,y,z=order['grant'],work['target'],receipt['box']
        base=facts,keep,x is not None,x==y,y==z,x==z
        d=observer.shortage(ledger,y) if ledger is not None else None
        added=d is not None,d is not None and d==x,d==y,d==z
        previous.a.check(r['truth'] in ('q0',code))
        out.append((code,base,added,r['truth']))
    previous.a.check(len(out)==320)
    return out


def group(items,augmented):
    tables=defaultdict(lambda:defaultdict(Counter))
    for code,base,extra,truth in items:
        key=base+extra if augmented else base
        tables[code][key][truth]+=1
    return tables


def transfer(first,second,augmented):
    """Additional analysis after both runs. No adjustment of either executed policy."""
    ref=group(first,augmented)
    result=Counter()
    for code,base,extra,truth in second:
        key=base+extra if augmented else base
        counts=ref[code].get(key)
        if not counts:
            result['unseen']+=1
        elif len(counts)>1:
            result['mixed']+=1
        else:
            result['right' if truth in counts else 'wrong']+=1
    return dict(result)


def paired_completion():
    """Split the 16 changed outcomes by joint completion, independently of the observer."""
    data=receiver_check.raw(run.BASE)
    def cells(first,second):
        counts=Counter()
        for i,c,extra in data[first]:
            if extra:
                continue
            labels=[]
            for arm in (first,second):
                ordinary,additional=[data[arm][i,c,e] for e in (False,True)]
                previous.a.check(ordinary[1] and additional[1])
                labels.append(str(int(ordinary[0]))+str(int(additional[0])))
            counts['->'.join(labels)]+=1
        return dict(counts)
    phases=cells('phase','ledger_phase')
    direct=cells('observable','ledger_direct')
    previous.a.check(phases==direct and sum(phases.values())==160)
    previous.a.check(phases=={'11->11':120,'00->11':3,'01->11':6,
                              '01->01':5,'10->10':22,'10->11':4})
    return phases


def report():
    first=extract(audit.OBS,audit)
    second=extract(compare.OBS,run)
    out={}
    for mode in (False,True):
        out['ledger' if mode else 'base']=dict(
            first=totals(group(first,mode)), second=totals(group(second,mode)),
            both=totals(group(first+second,mode)),
            first_to_second=transfer(first,second,mode))
    previous.a.check(out['base']['first']['with_limit']==out['base']['second']['with_limit']==109)
    previous.a.check([out['ledger'][k]['with_limit'] for k in ('first','second','both')]==[215,234,403])
    out['second_joint_completion']=paired_completion()
    return out


if __name__=='__main__':
    print(json.dumps(report(),indent=2))
