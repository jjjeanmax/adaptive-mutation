"""Verify live decisions against independent selection, then score all four schedules."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import paired101 as paired
from paired101 import (HERE, choose, GRIDS, COMMON, records, START, STEP, HORIZON,
                       PROFILES, changes, stats, require, read)
from measure101 import check_reference, FILES, CONDITIONS, PIN, sha, MODES, DUE, pack
from cadence85 import quantile

VIEWS = ('raw', 'usable', 'common', 'delay5')
FIELDS = ('n','hit','wrong','unknown','late','deadline','use_n','use_hit','use_wrong',
          'use_late','use_unknown','use_changed','use_as_0','false_active','false_routine',
          'use_5_as_4','use_false_active','wholly_routine','routine_alert','pass_both')


def clock(rows):
    require(len(rows)==477,'timing length')
    free = 0
    out = []
    for i,(parsed,checked,total) in enumerate(rows):
        nominal = START+i*STEP
        t = max(nominal,free)
        require(all(type(k) is int for k in (parsed,checked,total))
                and 0<parsed<=checked<=total, 'timing order')
        out.append((t+parsed, t+checked, t+total, t-nominal))
        free = t+total
    return out


def guarded(code,cut,end,final):
    return 6 if final or end>cut+DUE else code


def verify(log,times,m,digest):
    answers = []
    series = []
    for i in range(len(log)):
        t = START+i*STEP
        k,v = choose(log,i,m)
        require(i<=k<=min(i+2,len(log)-1),'query binding')
        parsed,checked,total,busy = times[k]
        call = guarded(v,t,checked,k==len(log)-1)
        answers.append([k,v,call])
        series.append((t,k-i,v,call,parsed,checked,total))
    require(sha256(pack(answers)).hexdigest()==digest,'live answer differs from replay')
    return series


def transitions(seq,ts,qs,target):
    cuts, delivered, codes = map(list,zip(*seq))
    require(all(a<b for a,b in zip(delivered,delivered[1:])), 'ordered delivery')
    intervals = [(a,q,min(b,HORIZON)) for a,q,b in zip(ts,qs,[*ts[1:],HORIZON],strict=True)
                 if a<HORIZON]
    outcomes = changes(dict(cuts=cuts,arrivals=delivered,calls=codes,segments=intervals))
    for (_,prev,_),row in zip(intervals[:-1],outcomes,strict=True):
        q = row['q']
        keys = ['all','q'+str(q)]
        if (prev,q) in ((3,4),(4,5)):
            keys.append(f'q{prev}{q}')
        for k in keys:
            target[k].update({name:int(row[name]) for name in ('hit','paired','no_opportunity','held')})
            target[k]['n'] += 1


def compact(c):
    return {f:c[f] for f in FIELDS}


def condition(mode,truth):
    runs,digest = check_reference(mode)
    trace = read(mode+'101_clock')
    require(trace['prior']==digest and trace['condition']==mode and trace['models']==PIN and
            trace['files']=={s:sha(HERE/s) for s in FILES},'trace keys')
    table = {m:{k:[{p:stats.blank() for p in PROFILES} for g in GRIDS] for k in VIEWS} for m in MODES}
    held = {m:[stats.blank() for g in GRIDS] for m in MODES}
    timing = {m:[Counter() for g in GRIDS] for m in MODES}
    trans = {m:[defaultdict(Counter) for g in GRIDS] for m in MODES}
    alerts = {m:[set() for g in GRIDS] for m in MODES}
    latencies = {m:[[] for g in GRIDS] for m in MODES}
    seen = set()
    queue = []
    for pos,((uid,log),(other,raw,hashes)) in enumerate(zip(runs,trace['runs'],strict=True)):
        part = 'r05' if pos<36 else 'r06'
        require(uid==other and (part,uid) not in seen and len(log)==477,'raw identity')
        seen.add((part,uid))
        times = clock(raw)
        if pos>=36:
            queue.extend(t[3] for t in times if t[3])
        p,ts,qs,normal = truth[part][uid]
        for m in MODES:
            seq = [[] for _ in GRIDS]
            for i,(t,offset,v,usable,parsed,checked,end) in enumerate(verify(log,times,m,hashes[m])):
                g = i%4
                if pos<36:
                    stats.score(held[m][g],ts,qs,t,end,v,normal,offset,HORIZON)
                    continue
                call = guarded(usable,t,end,False)
                seq[g].append((t,end,call))
                latencies[m][g].append(end-t)
                timing[m][g].update(n=1,late_parse=parsed>t+DUE,late_check=checked>t+DUE,
                                    late_return=end>t+DUE,extra_removed=usable!=call,
                                    filtered=v!=call,terminal=i+offset==476,
                                    guarded_late=v!=6 and end>t+DUE and i+offset!=476,
                                    outside=end>=HORIZON, raw_outside=v!=6 and end>=HORIZON)
                if normal and call not in (0,6):
                    alerts[m][g].add(uid)
                for k,answer,at in (('raw',v,end),('usable',call,end),
                                    ('delay5',v,end+5_000_000),('common',v,end)):
                    if k!='common' or i//4<COMMON:
                        stats.score(table[m][k][g][p],ts,qs,t,at,answer,normal,offset,HORIZON)
            if pos>=36:
                for g in GRIDS:
                    transitions(seq[g],ts,qs,trans[m][g])
    require(seen=={(part,u) for part,rows in truth.items() for u in rows},'archive coverage')
    result = {}
    for m in MODES:
        output = {}
        for label,grids in table[m].items():
            totals,stable,failures,phases = [],[],[],[]
            for g,profiles in enumerate(grids):
                total = Counter()
                by_phase = [Counter() for _ in range(6)]
                for profile,cells in profiles.items():
                    total.update(stats.finish(cells))
                    for q,c in enumerate(cells):
                        by_phase[q].update(c)
                        if not c['pass_both']:
                            failures.append([g*50,profile,q,compact(c)])
                require(total['n']==216*(COMMON if label=='common' else 119 if g else 120),
                        'grid population')
                totals.append(compact(total))
                phases.append([compact(c) for c in by_phase])
            stable = [sum(all(grid[p][q]['pass_both'] for grid in grids)
                          for p in PROFILES) for q in range(6)]
            output[label] = dict(totals=totals,failures=failures,stable=stable,phase=phases)
        for g in GRIDS:
            require(trans[m][g]['all']['n']==2594 and
                    timing[m][g]['outside']==timing[m][g]['n']-output['raw']['totals'][g]['use_n'],
                    'outside recording')
        result[m] = dict(views=output,transitions=trans[m],timing=timing[m],
                         held=[compact(stats.finish(c)) for c in held[m]],
                         latency_ns=[[quantile(a,50),quantile(a,99),max(a)] for a in latencies[m]])
    return dict(methods=result,trace=sha(HERE/(mode+'101_clock.json')),
                queue_count=len(queue),max_queue_ns=max(queue,default=0)), alerts

def aggregate(parts,alerts):
    results = {}
    for m in MODES:
        items = [p['methods'][m] for p in parts.values()]
        views = {}
        for label in VIEWS:
            rows = [r['views'][label] for r in items]
            views[label] = dict(
                totals=[paired.pool(r['totals'][g] for r in rows) for g in GRIDS],
                stable=[sum(r['stable'][q] for r in rows) for q in range(6)],
                phase=[[paired.pool(r['phase'][g][q] for r in rows) for q in range(6)] for g in GRIDS])
        result = dict(views=views, timing=[paired.pool(r['timing'][g] for r in items) for g in GRIDS],
                      held=[paired.pool(r['held'][g] for r in items) for g in GRIDS],
                      alerts=[dict(replays=sum(len(r[m][g]) for r in alerts),
                                   records=len(set.union(*(r[m][g] for r in alerts)))) for g in GRIDS],
                      transitions=[{k:paired.pool(r['transitions'][g][k] for r in items)
                                    for k in items[0]['transitions'][g]} for g in GRIDS])
        require(sum(t['n'] for t in result['timing'])==618192 and
                sum(t['n'] for t in result['held'])==103032,'all requests')
        results[m] = result
    return results


def run(folder):
    truth = {s:records(folder,s) for s in ('r05','r06')}
    parts, alerts = {}, []
    for mode in CONDITIONS:
        parts[mode],seen = condition(mode,truth)
        alerts.append(seen)
        print(mode, 'verified',flush=True)
    return dict(details=parts,totals=aggregate(parts,alerts))


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    result = run(Path(folder))
    stats.write('score101_result',result,args)
    for m,r in result['totals'].items():
        print(m,[(name,[t['pass_both'] for t in v['totals']],sum(v['stable']))
                 for name,v in r['views'].items()])
