"""Recheck immutable inputs, recompute prefix-only decisions, then join all three outcomes."""
from collections import Counter, defaultdict
from contextlib import closing
import json
from itertools import product
import sqlite3
import sys

from launch46 import HERE, OUTPUT, pins
from common45 import AGE, check, wire, digest
from observer46 import NAMES, predict
from design46 import grid
sys.path.insert(0,str(HERE.parent/'closed_loop'/'sender'))
from source_history import at_6f7815c

INDEX = {'internal':'97050ea8103495cbd6daafe66df6567b5b457dbeb73f5f69c9d5bd51e965db1a',
         'mtd':'c4ad10034791ae5dcdd42d587bca48a54beefc1d713781a8801543a15528f037'}
ROLES = ('supplier','need','final')


def primary(folder):
    expected = json.loads((folder/'index.json').read_bytes())
    check(digest((folder/'index.json').read_bytes())==INDEX[folder.name])
    check(set(expected)==set(OUTPUT)|{'prepared.json','code.json'})
    for file,h in expected.items():
        check(digest((folder/file).read_bytes())==h)
    check(json.loads((folder/'prepared.json').read_bytes())==dict(mode='full',grid=expected['grid.json']))
    check({n:digest(raw) for n,raw in at_6f7815c(pins()).items()}==json.loads((folder/'code.json').read_bytes()))
    plan = json.loads((folder/'grid.json').read_bytes())
    check(sorted(tuple(x[:5]) for x in plan)==sorted(grid()))
    check(all(len(x)==6 and x[5] in (0,1) for x in plan))
    lines = (folder/'issued.jsonl').read_bytes().splitlines()
    check(len(lines)==len(plan)*2==1920)
    return plan, list(map(json.loads,lines))


def read(folder, db, sql):
    uri = (folder/(db+'.sqlite')).as_uri()+'?mode=ro&immutable=1'
    with closing(sqlite3.connect(uri,uri=True)) as conn:
        check(conn.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
        data = conn.execute(sql).fetchall()
        result = {k:v for k,*v in data}
        check(len(data)==len(result)==1920)
        return result


def outcome(answer, q):
    return '-' if q not in answer else '+' if len(answer)==1 else '?'


def replay(folder):
    plan, rows = primary(folder)
    orders = read(folder,'owner','SELECT tx,cell,stamp FROM orders')
    facts = read(folder,'receiver','''
        SELECT n.tx,o.cell,r.cell,b.cell,n.stamp,r.stamp,p.stamp,r.product,n.units
          FROM needs n JOIN opening o USING(tx) JOIN reserve r USING(tx)
          JOIN balances b USING(tx) JOIN posting p USING(tx)
         WHERE o.ref=n.ref AND n.units=o.units AND n.units=r.units
           AND b.cell=p.cell AND b.remaining=0 AND b.product=r.product''')
    check(orders.keys()==facts.keys())
    previous, seen = 0, set()
    for i, row in enumerate(rows):
        j,old,apart,flip,fault,first = plan[i//2]
        data, result, begin, end = [row[n] for n in ('input','result','begin','received')]
        obs = data['obs']
        tx = obs['key'][3]
        check(tx not in seen and begin==data['begin'])
        seen.add(tx)
        tick, issued = result['tick'], result['issued']
        calculated = predict(data,tick,exercise=True)
        default = predict(data,tick)
        check(wire(dict(tick=tick,issued=issued,default=default,**calculated))==wire(result))
        check(default['automatic_defender_action_authorized'] is False)
        check(calculated['automatic_defender_action_authorized'] is False)
        # No plan fields or reference tables are passed to either prediction.
        ordered, start = orders[tx]
        wanted, reserved, final, opened, held, settled, raw, units = facts[tx]
        check(previous<begin<=opened<=start<obs['seen']<=held<tick<=issued<=end<settled)
        previous = settled
        check(wire(json.loads(raw))==wire(obs['work']['product']) and units==len(json.loads(raw)))
        check((wanted!=ordered,final!=reserved,reserved!=ordered)==(apart,flip,first^(i%2)))
        qj = 'q'+str(j)
        check(all(a==(['q0',qj] if tick-begin<AGE else ['q0','q1','q2','q3','q4','q5'])
                  for a in default['answers'].values()))
        need, reserve = data['need'], data['reserve']
        check((need is None)==(fault=='no_need') and (reserve is None)==(fault=='no_reserve'))
        if need is not None:
            matches = [r[0] for r in need['rows'] if r[1]==need['ref']]
            check(need['at']==opened and need['units']==units and need['key']==obs['key'])
            check(len(matches)==1+(fault=='tie') and (wanted not in matches)==(fault=='swap_need'))
        if reserve is not None:
            check(reserve['at']==held and reserve['units']==units and reserve['key']==obs['key'])
            check((reserve['cell']!=reserved)==(fault=='swap_reserve'))
            check(wire(reserve['product'])==wire(json.loads(raw)))
        truths = ['q0' if a==b else qj for a,b in
                  [(ordered,reserved),(wanted,reserved),(wanted,final)]]
        a = calculated['answers']
        # The three mixed signatures described in PLAN.md are observable.
        classes = ('split' if len(a['copies'])!=1 else 'missing' if len(a['object'])!=1 else
                   ('0000' if a['copies']==['q0'] else '0022')+('same' if a['object']==['q0'] else 'diff'))
        check(calculated['query']==(classes in ('0000diff','0022same','0022diff')))
        groups = ('all','old/'+old,'receiver/'+fault,'apart/'+str(apart),'flip/'+str(flip),
                  'pattern/'+classes,'receiver/'+fault+'/apart/'+str(apart)+'/flip/'+str(flip),
                  'old/'+old+'/receiver/'+fault,'query/'+str(int(calculated['query'])))
        yield groups, truths, a, end-begin
    check(seen==set(orders))


def summarize(rows):
    counts, paired = defaultdict(Counter), defaultdict(Counter)
    elapsed = []
    for groups, truths, answers, ns in rows:
        elapsed.append(ns)
        for role, q in zip(ROLES, truths):
            source = outcome(answers['copies'],q)
            for name in NAMES:
                state = outcome(answers[name], q)
                for group in groups+('phase/'+q,):
                    k = '/'.join((group,role,name))
                    bucket = counts[k]
                    bucket[state] += 1
                    bucket['late'] += ns>=AGE
                    bucket['timely'] += state=='+' and ns<AGE
                    paired[k][source+state] += 1
    elapsed.sort()
    size = len(elapsed)
    def score(c):
        n = sum(c[x] for x in '+-?')
        return [c['timely'],c['-'],c['?'],c['late'],n,
                bool(n and 5*c['timely']>=4*n and 20*c['-']<=n)]
    return dict(times_ns=[elapsed[0],elapsed[size//2-1],elapsed[size//2],
                          elapsed[(95*size+99)//100-1],elapsed[-1]],
                scores={k:score(c) for k,c in counts.items()},
                pairs={k:[c[a+b] for a,b in product('+-?',repeat=2)] for k,c in paired.items()})


def report():
    return {node:summarize(replay(HERE/node)) for node in INDEX}


if __name__=='__main__':
    data = report()
    check(wire(data)==wire(json.loads((HERE/'counts.json').read_bytes())))
    for node,r in data.items():
        print(node,r['times_ns'])
        for role in ROLES:
            print(role,{n:r['scores']['all/'+role+'/'+n][:3] for n in NAMES})
