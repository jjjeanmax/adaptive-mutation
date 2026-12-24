"""Paired review of stability on exactly the same cuts. Nothing here enters training."""
from bisect import bisect_left
from collections import Counter
import sys
from pathlib import Path
from cadence85 import (HERE, MODELS, DENSE, EXTRA, PROFILES, changes, compare, windows,
                       timeline, read, sha, write, runs, check)
from phase_replay.stability import KIND


def prior_available(rows, ms):
    """The latest delivered decision before the boundary may predate the final cut."""
    scores = Counter()
    for row in rows:
        spans = row['segments']
        arrivals = [t+ms*1_000_000 for t in row['arrivals']]
        for (start,prev,stop),event in zip(spans[:-1],changes(row,ms),strict=True):
            i = bisect_left(arrivals,stop)-1
            ok = i>=0 and row['cuts'][i]>start and row['calls'][i]==prev
            scores['old'] += int(ok)
            scores['pair'] += int(ok and event['hit'])
            scores['pair_latest'] += int(ok and event['latest'])
            scores['pair_held'] += int(ok and event['held'])
    return scores


def impact(a,b):
    counter = Counter()
    for old,new in zip(a,b,strict=True):
        check(old['labels']==new['labels'],'labels')
        for q,x,y in zip(old['labels'],old['calls'],new['calls'],strict=True):
            if x==y:
                continue
            check(x==6 and y<6,'only uncertainty may change')
            counter['resolved'] += 1
            counter['correct'] += int(q==y)
            counter['wrong'] += int(q!=y)
            if q==0 and y!=0:
                counter['benign_fp' if old['benign'] else 'mixed_fp'] += 1
            counter['missed_active'] += int(q!=0 and y==0)
            counter['wrong_active'] += int(q!=0 and y not in (0,q))
    return counter


def verify(records, name):
    origin = read(HERE/'cadence85_result.json')[name]
    old = HERE/(name+'85.json')
    check(sha(old)==origin['trace'], 'changed baseline')
    path = HERE/('stable_'+name+'85.json')
    log = read(path)
    check(log['model']==name and log['selection']==MODELS[name] and log['kind']==KIND,'model')
    groups = {p:dict(base=[],dense=[]) for p in PROFILES}
    for r,(rid,data),(rid2,obs) in zip(records,read(old)['runs'],log['runs'],strict=True):
        check(r['run_id']==rid==rid2,'bad pair')
        group = groups[r['profile']]
        group['base'].append(timeline(r,DENSE,data))
        group['dense'].append(timeline(r,DENSE,obs))
    result = dict(trace=sha(path),selection=MODELS[name],profiles={})
    for p,g in groups.items():
        check(windows(g['base'])==origin['profiles'][p]['dense'],'baseline')
        entry = dict(changed=impact(g['base'],g['dense']),stable=windows(g['dense']),
                     anchors=windows(g['dense'],4))
        for ms in EXTRA:
            effect = compare(g,ms)
            check(effect['counts']['base']==origin['profiles'][p][str(ms)]['counts']['dense'],'transitions')
            # In cadence85.compare the second argument is called dense. Here both are dense.
            entry[str(ms)] = dict(stable=effect['counts']['dense'],paired=effect['paired'],
                                  latest_prior={k:prior_available(g[role],ms)
                                     for k,role in [('original','base'),('stable','dense')]},
                                  per_phase=effect['by_destination']['dense'],
                                  families=effect['families_with_changes'],
                                  timely=windows(g['dense'],extra_ms=ms)['timely'])
        result['profiles'][p] = entry
    cols = list(result['profiles'].values())
    result['changed'] = sum((c['changed'] for c in cols),Counter())
    for method in ('anchors','stable'):
        result[method] = dict(n=sum(c[method]['n'] for c in cols),
            **{k:sum(sum(c[method][k]) for c in cols) for k in ('timely','excluded','ambiguous')},
            **{k:sum(len(c[method][k]) for c in cols) for k in ('pass_error','pass_both')},
            benign={k:sum(c[method]['benign'][k] for c in cols) for k in cols[0][method]['benign']})
    for ms in map(str,EXTRA):
        result[ms] = dict(stable={k:sum(c[ms]['stable'][k] for c in cols) for k in cols[0][ms]['stable']},
            latest_prior={m:sum((c[ms]['latest_prior'][m] for c in cols),Counter())
                          for m in ['original','stable']})
    return result


if __name__=='__main__':
    archive = runs(Path(sys.argv[1]),'r06')
    data = {n:verify(archive,n) for n in MODELS}
    dest = HERE/'stability85_result.json'
    if sys.argv[2:]==['--write']:
        write(dest,data)
    else:
        check(read(dest)==data,'changed result')
    for n,r in data.items():
        print(n,r['changed'],r['anchors'],r['stable'])
        print(r['0'])
        for p,row in r['profiles'].items():
            print(p,row['stable']['pass_both'],row['stable']['pass_error'],row['changed'])
