"""Run-level results and first stable calls. Keep the 228C predictions fixed."""
from collections import Counter
import json
from itertools import product
from pathlib import Path
import sys

import score228c as trial
from score228c import HERE, a, check, ordering as o


def valid(row):
    return row[0]>0 and o.valid_counts(row)


def counts(subset):
    return [len(subset),sum(x[0] for x in subset),sum(x[1] for x in subset)]


def split(root):
    check(a.c.digest(HERE/'score228c.json')==
          '28fe36c4d962ff70868bb2b4466620ebcc013357a4c49551403a5e983e10eec1')
    result = trial.score(root)
    check(result==json.loads((HERE/'score228c.json').read_bytes()))
    records = {k.replace('/dispatch','/unique'):v
               for k,v in trial.load()['records'].items() if not k.endswith('/unique')}
    labels,blocks,_ = o.get_groups(root)
    index, exposures = [],Counter()
    eligible,after_stop = Counter(),[]
    clock = o.audit.clock
    for i,rec in enumerate(trial.prior.f.m.source(root)):
        refs = trial.t.prior.reference(rec)
        _,starts = trial.t.prior.groups(refs)
        for j in sorted(starts):
            x = refs[j]
            event = rec['truth'][x[7]]
            delta = x[0]-clock(event['time_s'])
            check(delta>0 and x[3]==event['state'])
            if delta < clock(0.25):
                eligible[x[3]] += 1
            if x[3] == 0:
                check(event['reason']=='agent_stopped')
                check(any(clock(event['time_s']) < clock(e['started_s']) <= x[0]
                          <= clock(e['ended_s']) for e in rec['episodes']))
                after_stop.append([i,delta])
        for j,r in enumerate(refs):
            index.append((i,j in starts))
        for change in rec['truth'][1:]:
            if change['time_s'] < rec['observation_end_s']:
                exposures[change['state']] += 1
    check(len(index)==6088 and sum(s for _,s in index)==93)
    cases = {}
    ranges = []
    for i in range(12):
        ids = [j for j,x in enumerate(index) if x[0]==i]
        edges = [g for g in blocks if index[g[0][0]][0]==i]
        check(all(index[j][0]==i for g in edges for j in g[0]))
        ranges.append((ids,edges))
    for mode,r,size in product(o.MODES,range(2),o.SIZES):
        k = f'{mode}/{r}/{size}'
        out = o.read_forecasts(records,mode,r,size)
        first = [[] for _ in o.Q]
        by_run = []
        for i,(ids,edges) in enumerate(ranges):
            fixed = [j for j in ids if labels[j][0]==labels[j][1]]
            for j in fixed:
                if index[j][1]:
                    q = labels[j][0]
                    mask,ok = out[j]
                    first[q].append((ok and mask==1<<q,not mask & (1<<q)))
            base = o.contribution(fixed,0,labels,out)
            def tally(cuts):
                table = [x.copy() for x in base]
                for cut,(local,_,_) in zip(cuts,edges,strict=True):
                    delta = o.contribution(local,cut,labels,out)
                    for q in o.Q:
                        for col in range(3):
                            table[q][col] += delta[q][col]
                check(sum(row[0] for row in table)==len(ids))
                return table
            primary = tally([0]*len(edges))
            choices = [tally(v) for v in product(*(range(low,len(g)+1) for g,low,_ in edges))]
            missed = [sum(not valid(z[q]) for z in choices) if primary[q][0] else None for q in o.Q]
            by_run.append(dict(run=i,n=len(ids),primary=primary,conditional=len(choices),
                failed=missed,passes=sum(all(map(valid,z)) for z in choices)))
        full = [row for row in by_run if all(t[0] for t in row['primary'])]
        check([x['run'] for x in full]==[4,5,10,11])
        cells = result['stats'][k+'/dispatch/common']
        starts = list(map(counts,first))
        for col,name in enumerate(('n','common','excluded')):
            check(sum(x[col] for x in starts)==cells['first'][name])
            for q in o.Q:
                check(sum(row['primary'][q][col] for row in by_run)==cells[f'q{q}'][name])
        cases[k] = dict(by_run=by_run,first=starts,complete=len(full),
                        primary_pass=sum(all(map(valid,row['primary'])) for row in full),
                        some_pass=sum(row['passes']>0 for row in full),
                        robust_pass=sum(row['passes']==row['conditional'] for row in full))
    check(len(after_stop)==3 and sum(eligible.values())==90)
    return dict(cases=cases,clock_second=clock(1), after_stop=after_stop,
                eligible=[eligible[q] for q in o.Q], changes=[exposures[q] for q in o.Q],
                script=a.c.digest(Path(__file__)),corporate=None,trace=trial.LOCK)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(trial.c.verify_or_write(HERE/'runs228c.json',split(Path(sys.argv[1])),len(sys.argv)==3))
