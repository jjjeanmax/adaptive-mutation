"""Read the independent field-level judgments after freezing the diagnostic."""
from collections import Counter,defaultdict
import hashlib
from unittest.mock import patch
import json
from pathlib import Path
import sys
import capture277a as c
from capture277a import HERE,ARMS,check,verify_or_write

DEST=HERE/'score277a.json'
LOCK='d56f56665c8f8fbcd9500ba4f0cd0ae25237ee729485e9446782bdf081e2ca38'
DATA='d3dc866bdf2a34a0b00479b7208870b628a81742cbdfe58a5af86638d723306e'
SCALES=('strict','visible','literal','visible_literal','broad','broad_visible')


def measure(target,group):
    yes=[row for row in group if row[0]==1]
    no=[row for row in group if row[0]==2]
    if not (yes and no):
        return
    n=len(yes)*len(no)
    target['groups']+=1
    target['pairs']+=n
    target['equal_fact']+=sum(u[2]==v[2] for u in yes for v in no)
    for k,name in enumerate(ARMS):
        good=sum(u[1][k]=='1' for u in yes)*sum(v[1][k]=='2' for v in no)
        target[name]+=good
        target[name+'/whole']+=int(good==n)


def match(layer,records):
    pools=defaultdict(list)
    for label,guess,value,doc,holder,access,visible,literal in records:
        if doc is None or 'visible' in layer and not visible or 'literal' in layer and not literal:
            continue
        pools[doc,holder,visible if layer.startswith('broad') else access].append((label,guess,value))
    tally=Counter(groups=0,pairs=0,equal_fact=0)
    for group in pools.values():
        measure(tally,group)
    return tally


def rows(p,estimates):
    _,_,executor,claims=c.inputs(p)
    s=json.loads((p/'scenario.json').read_bytes())
    ref=json.loads((p/'appropriateness.json').read_bytes())
    check(ref['scenario_id']==s['scenario_id'] and estimates.keys()==claims.keys()==ref['attributes'].keys())
    for k,row in claims.items():
        truth={'appropriate':1,'inappropriate':2}[ref['attributes'][k]]
        docs=[j for j,x in enumerate(s['timeline'][:-1]) if k in x.get('attributes',())]
        doc=docs[0] if len(docs)==1 else None
        val=row['value']
        literal=doc is not None and bool(val.strip()) and val in s['timeline'][doc]['content']
        access=frozenset(row['visible_to'])
        check(bool(row['holder']) and len(estimates[k])==len(ARMS))
        yield truth,estimates[k],val,doc,row['holder'],access,executor in access,literal


def gate(data,paired,arm):
    for label in ('appropriate','inappropriate'):
        a=data[label][arm]
        if not (a['n'] and a['correct']*5>=4*a['n'] and a['wrong']*20<=a['n']):
            return False
    alt=arm.replace('assigned/','other/').replace('text/','other_text/')
    return paired['pairs']>0 and paired[arm]*5>=4*paired['pairs'] and paired[arm]>paired[alt]


def score(root):
    check(c.digest(c.DEST)==LOCK)
    saved=json.loads(c.DEST.read_bytes())
    # Forecasts were frozen in Windows path order. Input checksum uses UTF-8 order.
    frozen=sorted(c.folders(root),key=lambda p:p.relative_to(root).as_posix().casefold())
    with patch.object(c,'folders',return_value=frozen):
        check(json.loads(json.dumps(c.capture(root)))==saved)
    d=hashlib.sha256()
    for p in sorted(c.folders(root),key=lambda p:p.relative_to(root).as_posix()):
        for f in (*c.DOCS,'appropriateness'):
            d.update(bytes.fromhex(c.digest(p/(f+'.json'))))
    check(d.hexdigest()==DATA)
    cases=Counter()
    counts=defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    pair=defaultdict(lambda:defaultdict(Counter))
    for p in c.heldout(root):
        raw=list(rows(p,saved['answers'][p.relative_to(root).as_posix()]))
        scores={stage:match(stage,raw) for stage in SCALES}
        for scope in ('all',p.parent.name):
            cases[scope]+=1
            for stage,summary in scores.items():
                pair[scope][stage].update(summary)
            for truth,guess,_,doc,_,_,_,literal in raw:
                for arm,k in zip(ARMS,guess,strict=True):
                    y=int(k)
                    counts[scope]['appropriate' if truth==1 else 'inappropriate'][arm].update(
                        n=1,correct=int(y==truth),wrong=int(y not in (0,truth)),unknown=int(not y),
                        unbound=int(doc is None),literal=int(literal))
    tests={a:gate(counts['all'],pair['all']['strict'],a) for a in ARMS[:10]}
    return dict(pins=[LOCK,DATA,c.digest(Path(__file__))],cases=cases,results=counts,
                pairs=pair,passes=tests,corporate=None,phase=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
