"""Deferred service outcome and session-mode join for the sealed inbox forecasts."""
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import sys
import capture320b as c

OUT = c.HERE/'score320b.json'


def measure(rows):
    if not rows:
        return {'total':0}
    out = Counter()
    brier = Counter()
    calibration = {key:[[0,0.,0] for _ in range(10)] for key in ('position','full')}
    unif = 0.
    for y,base,full in rows:
        n = len(base)
        c.check(len(full)==n and 0<=y<n)
        out['total'] += 1
        out['first'] += y==0
        out['last'] += y==n-1
        unif += 1/n
        hits = []
        for key,p in zip(('position','full'),(base,full),strict=True):
            c.check(abs(sum(p)-1)<1e-8 and min(p)>=0)
            i = max(range(n),key=lambda j:p[j])
            out[key] += i==y
            hits.append(i==y)
            brier[key] += sum((x-(j==y))**2 for j,x in enumerate(p))
            a = calibration[key][min(int(10*p[i]),9)]
            a[0] += 1
            a[1] += p[i]
            a[2] += y==i
        out['gains'] += hits[1] and not hits[0]
        out['losses'] += hits[0] and not hits[1]
    result = dict(out)
    result['uniform_expected'] = round(unif,5)
    result['brier'] = {k:round(v/len(rows),8) for k,v in brier.items()}
    result['ece'] = {k:round(sum(abs(p-t) for _,p,t in cells)/len(rows),8)
                     for k,cells in calibration.items()}
    c.check(out['full']-out['position']==out['gains']-out['losses'])
    return result


def score(root,name,seal):
    path = c.data_file(root,name)
    c.check(c.digest(path)==seal['sha256'])
    predictions = {}
    with path.open('rb') as f:
        for record in f:
            k,g,ids,base,full = json.loads(record)
            predictions[tuple(k)] = (g,ids,base,full)
    counts,rows = defaultdict(Counter),defaultdict(list)
    events = c.audit(root,name)
    for k,mode,seq in c.client(root,name,True):
        first = c.inbox(seq)
        if isinstance(first,str):
            c.check(k not in predictions)
            continue
        g,ids,base,full = predictions.pop(k)
        c.check(g==first[0] and c.hashed([x['id'] for x in first[1]])==ids
                and len(first[1])==len(full))
        category = 'single' if len(full)==1 else 'multiple'
        y = c.outcome(k,seq,events.get(k),first)
        for group in (category,category+'_'+str(mode)):
            counts[group][y if isinstance(y,str) else 'verified'] += 1
            if type(y) is int:
                rows[group].append((y,base,full))
    c.check(not predictions)
    for key in ('multiple','single'):
        c.check(sum(counts[key].values())==seal['counts'].get(key,0))
    result = {k:measure(rows[k]) for k in sorted(counts)}
    print(name,result['multiple'],counts['multiple'],flush=True)
    return dict(flow=counts,scores=result)


def run(root):
    seal = json.loads(c.SEAL.read_bytes())
    c.check(c.code()==seal['code'] and c.digest(c.MOLE/'upstream_manifest.json')==seal['manifest'])
    for name in c.NAMES[1:]:
        c.check(c.digest(c.data_file(root,name))==seal['forecasts'][name]['sha256'])
    with ProcessPoolExecutor(max_workers=3) as pool:
        jobs = {name:pool.submit(score,root,name,seal['forecasts'][name])
                for name in c.NAMES[1:]}
        outcome = {name:job.result() for name,job in jobs.items()}
    if OUT.exists():
        c.check(json.loads(OUT.read_bytes())==outcome)
    else:
        OUT.write_text(json.dumps(outcome,indent=2,sort_keys=True)+'\n',encoding='utf8')


if __name__=='__main__':
    run(Path(sys.argv[1]))
