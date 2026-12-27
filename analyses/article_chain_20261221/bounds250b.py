"""Post-hoc timing bounds at fixed labels and fixed responses from trial 250B."""
from collections import Counter
import json
from pathlib import Path
import sys

import score250b as b

OUT = b.HERE / 'bounds250b.json'
PHASES = tuple('q'+str(i) for i in range(6))
SCENARIOS = ('measured', 'first_ideal', 'joint_ideal', 'all_ideal')


def shortfall(rows):
    return sum(max(0, (4*r['n']+4)//5-r['strict']) for r in rows)


def assess(rows, metric, scenario):
    data = [Counter(dict(r, strict=r[metric]+r[metric+'_'+scenario])) for r in rows]
    return dict(correct=sum(x['strict'] for x in data), missing=shortfall(data),
                passed=b.p.passes(data))


def audit(root):
    results = json.loads(b.OUT.read_bytes())
    records = b.sealed()['records']
    b.check(results['records'] == b.digest(b.x.OUT))
    prior = b.p.sealed()['records']
    old = b.s.sealed()['records']
    older = b.s.s.load()['records']
    b.s.s.r.old.edge.order.provenance(root)
    out = {}
    for i,rec in enumerate(b.s.x.u.h.old.h.f.m.source(root)):
        refs = b.s.s.r.old.reference(rec)
        for tag in results['paired']:
            _,rev,size = tag.split('/')
            if size != '4096':
                continue
            key = f'{i}/{tag}'
            name = key+'/'
            saved = results['runs'][key]['prepared']
            trace = records[name+'prepared'][0]
            hist = b.s.historical(older,name,[v for _,_,v in trace])
            controls = [[x[8] for _,_,rows in r[name+a][0] for x in rows]
                        for r in (records,prior,old) for a in ('plain','split')]
            limits = list(zip(*controls,hist,strict=True))
            counts = {q:Counter() for q in PHASES}
            j = 0
            for sent,_,rows in trace:
                n = len(rows)
                for k,v in enumerate(rows):
                    first = n > 1 and k == (n-1 if int(rev) else 0)
                    q = refs[j][3]
                    bit = 1 << q
                    c = counts[PHASES[q]]
                    valid = v[10] and v[11] == bit and 0 < sent < v[8] and v[9] < b.GAP
                    c.update(n=1, own=int(valid), excluded=int(not v[1]&bit),
                             used_excluded=int(not v[11]&bit))
                    for metric,limit in (('local',min(limits[j][:2])),('strict',min(limits[j]))):
                        c[metric] += int(valid and sent < limit)
                        if valid and sent >= limit:
                            c[metric+'_first_ideal'] += int(first)
                            c[metric+'_joint_ideal'] += int(n > 1)
                            c[metric+'_all_ideal'] += 1
                    j += 1
            b.check(j == len(refs) == len(limits))
            for q,c in counts.items():
                for col in ('n','excluded','used_excluded','own','local','strict'):
                    b.check(c[col] == saved.get(q,{}).get(col,0))
            out[key] = counts
    b.check(len(out) == 48)
    summary = {}
    for tag in results['paired']:
        if not tag.endswith('/4096'):
            continue
        all_runs = [out[f'{i}/{tag}'] for i in range(12)]
        complete = [d for d in all_runs if all(d[q]['n'] for q in PHASES)]
        b.check(len(complete) == 4)
        combined = [sum((d[q] for d in all_runs),Counter()) for q in PHASES]
        for metric in ('local','strict'):
            for scenario in SCENARIOS:
                rows = [assess(d.values(),metric,scenario) for d in complete]
                pooled = assess(combined,metric,scenario)
                passed = sum(r['passed'] for r in rows)
                if scenario == 'measured':
                    b.check(passed == results['timing'][tag+'/prepared']['full'][metric])
                summary[f'{tag}/{metric}/{scenario}'] = dict(
                    correct=pooled['correct'], pooled_missing=pooled['missing'],
                    full_runs_passed=passed, missing_by_full_run=[r['missing'] for r in rows])
    return dict(retrospective=True, records=results['records'], summary=summary, by_run=out)


if __name__ == '__main__':
    b.check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(b.s.s.r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
