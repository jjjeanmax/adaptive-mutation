"""Evaluate the frozen first-read evidence against later independently witnessed state."""
import sys
import json
from pathlib import Path
from collections import Counter, defaultdict

sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture331 import (ARCHIVES, base, check, pins, digest, hashed, ROOT, MOLE, RULES,
                        SEAL, DEST, COLUMNS, HERE)
from score326b import classify, matrix


def pairs(rows,same_actor):
    pools = defaultdict(lambda: [[],[]])
    for key,actor,card,truth,bits in rows:
        pools[card, actor if same_actor else None][truth].append((key,bits))
    tests = [(x[1],y[1]) for neg,pos in pools.values()
             for x,y in zip(sorted(neg), sorted(pos))]
    def hit(pair,method):
        a,b = pair
        return not a[RULES.index(method)] and b[RULES.index(method)]
    return dict(n=len(tests),right={r:sum(hit(p,r) for p in tests) for r in RULES},
                gains=sum(hit(p,'own_or_linked') and not hit(p,'own') for p in tests),
                losses=sum(not hit(p,'own_or_linked') and hit(p,'own') for p in tests))


def run(name,seal):
    base.NAME = name
    p = DEST / (name+'.jsonl')
    check(digest(p)==seal['predictions'])
    frozen = {k:(b,v) for k,b,v in map(json.loads,p.read_bytes().splitlines())}
    check(len(frozen)==seal['counts']['forecasts'])
    calls = base.load(ROOT,True)
    by_key = defaultdict(list)
    for e in calls:
        by_key[e.at.day,e.at.object_id].append(e)
    reasons, stats, rows = Counter(), Counter(), []
    signals, versions = defaultdict(Counter), defaultdict(Counter)
    ids = set()
    for uid,e in base.attempts(calls,stats):
        bits,revs = frozen.pop(uid)
        a = e.at
        outcome = classify(e,by_key[a.day,a.object_id])
        reasons[str(outcome)] += 1
        for col,rev in zip(COLUMNS,revs,strict=True):
            if bits[RULES.index(col)]:
                signals[col][str(outcome)] += 1
                valid = ('unspecified' if not rev else 'unbound' if not e.revision else
                         'match' if rev==hashed(str(e.revision[2])) else 'different')
                versions[col][valid] += 1
        if type(outcome) is int:
            rows.append(((a.clock,a.stamp,uid),a.actor,hashed((e.args,e.data)),outcome,bits))
            ids.add(e.revision)
    check(not frozen and dict(stats)==seal['counts'])
    return dict(outcomes=reasons,signals=signals,versions=versions,resolved=len(rows),
                different_versions=len(ids),pairs=pairs(rows,False),same_actor=pairs(rows,True),
                matrices={r:matrix(rows,i) for i,r in enumerate(RULES)})


if __name__=='__main__':
    stamp=json.loads(SEAL.read_bytes())
    check(stamp['pins']==pins() and stamp['rules']==list(RULES)
          and stamp['manifest']==digest(MOLE/'upstream_manifest.json'))
    result={}
    for name in ARCHIVES:
        r=result[name]=run(name,stamp['results'][name])
        print(name,r['resolved'],r['pairs'],r['signals'],flush=True)
    target=HERE/'score331.json'
    if target.exists():
        check(json.loads(target.read_bytes())==result)
    else:
        with target.open('x',encoding='utf8',newline='\n') as f:
            print(json.dumps(result,sort_keys=True,indent=2,allow_nan=False),file=f)
