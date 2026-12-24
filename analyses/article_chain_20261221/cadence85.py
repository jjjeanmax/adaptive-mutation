"""Paired, retrospective comparison on r06. Does not fit a model or change eligibility."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_replay.cadence import DENSE, PRIOR, KIND, MODELS
from phase_replay.order_delivery import quantile
from phase_replay.order_fit import sha, write
from phase_replay.replay import GRID, PROFILES, check, runs, targets

P = LAB/'phase_replay'
LIMIT = 250_000_000
PHASES = range(6)
MEASURES = ['hit','paired','held','latest','paired_latest','paired_held']
EXTRA = (0,50,100)


def ns(t):
    return Decimal(str(t))*1_000_000_000


def timeline(record, grid, obs):
    cuts = [ns(t) for t in grid]
    refs = sorted(record['truth'],key=lambda x:x['time_s'])
    spans = [(ns(x['time_s']),x['state']) for i,x in enumerate(refs)
             if x['time_s']<grid[-1] and (not i or refs[i-1]['state']!=x['state'])]
    ends = [t for t,q in spans[1:]] + [cuts[-1]]
    check(all(a<b for (a,_),b in zip(spans,ends)), 'invalid reference')
    labels = [q for q,_ in targets(record,grid)]
    stops = [ends[bisect_left(ends,t)] for t in cuts]
    arrivals, calls, service, waits = [], [], [], []
    free = 0
    for t,(lag,call) in zip(cuts,obs,strict=True):
        check(type(lag) is int and lag>0 and type(call) is int and call in range(7), 'trace row')
        idle = max(t,free)
        waits.append(idle-t)
        free = idle+lag
        arrivals.append(free)
        calls.append(call)
        service.append(lag)
    return dict(cuts=cuts,labels=labels,stops=stops,calls=calls,arrivals=arrivals,service=service,
                waits=waits,segments=[(*s,e) for s,e in zip(spans,ends)],
                family=record['family'],benign=record['scenario']==0)


def windows(items, stride=1, extra_ms=0):
    cm = [[0]*7 for _ in PHASES]
    timely = [0]*6
    benign_runs = benign_fp = benign_unknown = benign_n = benign_any = 0
    late = censored = crossed = queued = 0
    times = []
    for row in items:
        fp = 0
        for i in range(0,len(row['cuts']),stride):
            q,call = row['labels'][i],row['calls'][i]
            cm[q][call] += 1
            if row['benign']:
                check(q==0,'S0 mixed state')
                fp += int(call in range(1,6))
                benign_unknown += int(call==6)
                benign_n += 1
            at = row['arrivals'][i]+extra_ms*1_000_000
            t = row['cuts'][i]
            times.append(row['service'][i])
            queued += int(row['waits'][i]>0)
            if t==row['cuts'][-1]:
                censored += 1
            elif at>=row['stops'][i]:
                crossed += 1
            elif at>t+LIMIT:
                late += 1
            elif call==q:
                timely[q] += 1
        benign_runs += int(row['benign'])
        benign_fp += fp
        benign_any += int(fp>0)
    n = list(map(sum,cm))
    unknown = [row[6] for row in cm]
    wrong = [n[q]-row[q]-row[6] for q,row in enumerate(cm)]
    allowed = [q for q in PHASES if n[q] and 20*wrong[q]<=n[q]]
    return dict(n=sum(n),denominators=n,confusion=cm,excluded=wrong,ambiguous=unknown,
                timely=timely,pass_error=allowed,
                pass_both=[q for q in allowed if 5*timely[q]>=4*n[q]],
                censored=censored,crossed=crossed,late_other=late,queued=queued,
                service_ns_p50=quantile(times,50),service_ns_p99=quantile(times,99),
                service_ns_max=max(times),benign=dict(n=benign_n,fp=benign_fp,unknown=benign_unknown,
                runs=benign_runs,affected=benign_any))


def changes(row, extra_ms=0):
    """Use the same phase intervals for every method, including short phases."""
    cuts = row['cuts']
    received = [v+extra_ms*1_000_000 for v in row['arrivals']]
    calls = row['calls']
    spans = row['segments']
    for (begin,prev,_),(start,q,stop) in zip(spans,spans[1:]):
        prior = bisect_left(cuts,start)-1
        old = (prior>=0 and cuts[prior]>begin and received[prior]<start and calls[prior]==prev)
        first = bisect_right(cuts,start)
        limit = bisect_left(received,stop)
        due = min(limit,bisect_right(received,start+LIMIT))
        hit = next((i for i in range(first,due) if calls[i]==q),None)
        latest = due>first and calls[due-1]==q
        success = hit is not None
        after = calls[hit+1:limit] if success else []
        wrong = any(a not in (q,6) for a in after)
        unsure = 6 in after
        held = success and not wrong and not unsure
        yield dict(q=q,hit=success,paired=success and old,held=held,latest=latest,
                   paired_latest=latest and old,paired_held=held and old,old=old,
                   no_opportunity=due<=first,wrong_after=wrong,unknown_after=unsure,
                   wrong_at_deadline=due>first and calls[due-1] not in (6,q),
                   ambiguous_at_deadline=due>first and calls[due-1]==6,
                   later_checked=bool(after),held_with_followup=held and bool(after))


def compare(groups, extra_ms):
    counters = {k:Counter() for k in groups}
    phases = {k:[Counter() for _ in PHASES] for k in groups}
    families = {m:Counter() for m in MEASURES}
    pairs = {m:Counter(dict(both=0,lost=0,gained=0,neither=0)) for m in MEASURES}
    for a,b in zip(groups['base'],groups['dense'],strict=True):
        check(a['segments']==b['segments'] and a['family']==b['family'],'unpaired')
        for x,y in zip(changes(a,extra_ms),changes(b,extra_ms),strict=True):
            for name,r in [('base',x),('dense',y)]:
                q = r.pop('q')
                counts = dict(total=1,**{k:int(v) for k,v in r.items()})
                counters[name].update(counts)
                phases[name][q].update(counts)
            for m in MEASURES:
                pairs[m][('neither','gained','lost','both')[2*x[m]+y[m]]] += 1
                families[m][a['family']] += y[m]-x[m]
    by_family = {m:dict(better=sum(v>0 for v in d.values()),same=sum(v==0 for v in d.values()),
                        worse=sum(v<0 for v in d.values())) for m,d in families.items()}
    for counts in counters.values():
        check(counts['total']==sum(counts[k] for k in ['latest','no_opportunity',
              'wrong_at_deadline','ambiguous_at_deadline']), 'missed endpoint')
    return dict(counts=counters,by_destination=phases,paired=pairs,families_with_changes=by_family)


def read(path):
    return json.loads(path.read_bytes())


def verify(archive,name):
    new = HERE/(name+'85.json')
    old = P/PRIOR[name]
    trace = read(new)
    check(trace['kind']==KIND and trace['selection']==MODELS[name] and trace['model']==name,'model')
    previous = read(P/('delivery_result.json' if name=='ordered' else 'background_result.json'))
    groups = {p:dict(base=[],dense=[]) for p in PROFILES}
    for r,(rid,obs),(rid2,expanded) in zip(archive,read(old)['runs'],trace['runs'],strict=True):
        check(r['run_id']==rid==rid2 and len(expanded)==len(DENSE) and
              [c for t,c in obs]==[c for t,c in expanded[::4]],'unmatched anchor')
        g = groups[r['profile']]
        g['base'].append(timeline(r,GRID,obs))
        g['dense'].append(timeline(r,DENSE,expanded))
    out = dict(model=name,selection=MODELS[name],trace=sha(new),baseline=sha(old),profiles={})
    for p,g in groups.items():
        check(len(g['base'])==72 and len({row['family'] for row in g['base']})==36,'population')
        entry = dict(base=windows(g['base']),anchors=windows(g['dense'],4),dense=windows(g['dense']))
        check(entry['base']['confusion']==entry['anchors']['confusion'],'anchor mismatch')
        for ms in EXTRA:
            entry[str(ms)] = compare(g,ms)
            if ms:
                for method,rows in g.items():
                    entry[str(ms)][method+'_timely'] = windows(rows,extra_ms=ms)['timely']
        saved = previous[p] if name=='ordered' else previous[p]['timing']
        check(saved['timely_same_state']==entry['base']['timely'] and
              saved['pass_phase']==entry['base']['pass_both'] and
              saved['delivered_250ms_before_next']==entry['0']['counts']['base']['hit'],'baseline')
        out['profiles'][p] = entry
    cols = list(out['profiles'].values())
    for method in ('base','anchors','dense'):
        out[method] = dict(n=sum(c[method]['n'] for c in cols),
            **{k:sum(sum(c[method][k]) for c in cols) for k in ('timely','excluded','ambiguous')},
            **{k:sum(len(c[method][k]) for c in cols) for k in ('pass_error','pass_both')},
            benign={k:sum(c[method]['benign'][k] for c in cols) for k in cols[0][method]['benign']})
    for ms in map(str,EXTRA):
        out[ms] = {m:{k:sum(c[ms]['counts'][m][k] for c in cols)
                      for k in cols[0][ms]['counts'][m]} for m in ('base','dense')}
        out[ms]['paired'] = {m:{k:sum(c[ms]['paired'][m][k] for c in cols)
                               for k in ('both','lost','gained','neither')} for m in MEASURES}
    return out


if __name__=='__main__':
    records = runs(Path(sys.argv[1]),'r06')
    data = {n:verify(records,n) for n in MODELS}
    dest = HERE/'cadence85_result.json'
    if sys.argv[2:]==['--write']:
        write(dest,data)
    else:
        check(read(dest)==data,'changed result')
    for n,r in data.items():
        print(n,r['base'],r['anchors'],r['dense'])
        for ms in map(str,EXTRA):
            print(ms,r[ms]['base'],r[ms]['dense'])
