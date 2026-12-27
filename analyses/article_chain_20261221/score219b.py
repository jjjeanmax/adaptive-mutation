"""Join the recorded inputs and clocks to prior classroom labels only offline."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import live219b as trial
from score219 import state
from groups219 import category
from live219b import (ARMS,ACTIVE,CLOCKS,ALL,LIMIT,SIZE,
                     m,p,v,t,HERE,check,digest)
import score208b as metrics

PIN = 'd1f90c44f845770029630e3bffefdf9b8d2a8928c46017b4ee242c6e6ab0aa31'
PAIR = dict.fromkeys(ARMS,'entry_control')
DELTA = {'distinct':'hint'}


def parse(row,job,g):
    check(len(row)==16*len(ARMS) and all(type(x) is int for x in row))
    table = {}
    for i,arm in enumerate(trial.order(job,g)):
        b = row[16*i:16*i+16]
        dispatch,issued,sent,closed,began,compute,made,bound,sample,chosen,ready,read,use,end,event,ok = b
        check(0<=dispatch<=issued<=sent<=closed)
        check(0<=began<=compute<=made<=ready<=read<=use<=end)
        check(began<=bound<=sample<=chosen<=ready)
        if arm in ACTIVE:
            check(event in (1,2,3))
        else:
            check(event==0 and dispatch==closed)
        check(ok==int(event==1 and use<LIMIT))
        check(event!=1 or issued<=sample)
        table[arm] = b
    return table


def grade(rec,groups,lost,job,forecast,refs,first,pairs):
    trace = t.unpack(rec['trace'])
    selected = defaultdict(list)
    windows = defaultdict(list)
    clocks = defaultdict(lambda:defaultdict(list))
    extra = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(Counter))
    n = len(refs)
    check(n==len(forecast)==len(lost) and 0<len(trace)==len(groups))
    check(rec['emitted']==dict.fromkeys(ACTIVE,v.m.p.coded(forecast)))
    check(set(rec['ledger'])==set(rec['applied'])==set(ARMS))
    for g,((_,batch),row) in enumerate(zip(groups,trace,strict=True)):
        table = parse(row,job,g)
        common = min(LIMIT,*(b[11] for b in table.values()))
        kind = category(batch)
        solo = len(batch)==1 and lost[batch[0][0]]
        for arm,b in table.items():
            ref = table[PAIR[arm]]
            dispatch,issued,sent,closed,began,compute,made,bound,sample,chosen,ready,read,use,end,event,ok = b
            d = clocks[arm]
            for k,value in zip(CLOCKS,b[:14],strict=True):
                d[k].append(value)
            d['end_minus_control'].append(end-ref[13])
            d['chosen_minus_control_read'].append(chosen-ref[11])
            d['chosen_minus_made'].append(chosen-made)
            d['compute_cost'].append(made-compute)
            if arm in ACTIVE:
                d['evaluation'].append(issued-dispatch)
                d[kind+'_evaluation'].append(issued-dispatch)
                d[kind+'_close'].append(closed-sent)
                d[kind+'_total'].append(closed-dispatch)
                d['close'].append(closed-sent)
                if solo:
                    d['hidden_solo'].append(issued-dispatch)
                    d['hidden_solo_close'].append(closed-dispatch)
            for j,_,_ in batch:
                check(j==len(selected[arm]))
                used = forecast[j] if ok else ALL
                selected[arm].append(used)
                windows[arm].append((bool(ok),chosen<read and chosen<LIMIT,chosen<ref[11]))
        for j,_,_ in batch:
            good = forecast[j]==1<<refs[j][3]
            tags = ['all',f'q{refs[j][3]}',kind,f'{kind}_q{refs[j][3]}']
            if solo:
                tags.append('hidden_solo')
            if j in first:
                tags.append(f'first_q{refs[j][3]}')
            values = {}
            for arm in ACTIVE:
                b = table[arm]
                scores = state(b,table[PAIR[arm]][11],common,good)
                scores['issued_in_time'] = good and b[1]<common
                values[arm] = scores
                for tag in tags:
                    stats = extra[arm][tag]
                    stats.update({k:int(q) for k,q in scores.items()
                                  if k not in ('correct','strict') or tag.startswith(('distinct','shared','solo','hidden_solo'))})
                    if tag.startswith(('distinct','shared','solo','hidden_solo')):
                        stats.update(n=1,issued_correct=int(good))
            for new,base in DELTA.items():
                for tag in tags:
                    for k in ('correct','strict','common','before_made','issued_in_time'):
                        a,y = values[base][k],values[new][k]
                        changes[new][tag][k+'_gain'] += int(y and not a)
                        changes[new][tag][k+'_loss'] += int(a and not y)
    results = {}
    for arm,values in selected.items():
        check(len(values)==n and v.m.p.coded(values)==rec['applied'][arm]
              and metrics.ledger(values,SIZE)==rec['ledger'][arm])
        if arm not in ACTIVE:
            continue
        row = metrics.score(values,windows[arm],forecast,refs,first,pairs)
        for tag,stats in extra[arm].items():
            out = row[tag]
            out.update(stats)
            check(out['issued_correct']==out['correct']+out['tied_correct']+out['missed'])
            check(out['common']<=out['strict']<=out['correct']<=out['ordered'])
            if tag.startswith('q'):
                out.update(runs=1,pass_runs=metrics.meets(out))
        results[arm] = dict(row)
    for new,base in DELTA.items():
        for tag,stats in changes[new].items():
            for k in ('correct','strict','common','before_made','issued_in_time'):
                check(results[new][tag][k]-results[base][tag][k]==stats[k+'_gain']-stats[k+'_loss'])
    return results,clocks,changes


def run(root):
    check(digest(HERE/'live219b.json')==PIN)
    doc = p.c.read('live219b')
    prepared_record = p.c.read('sealed219b')['records']
    check(doc['pins']==trial.pins() and doc['fields']==[*CLOCKS,'event','accepted'])
    _,locked = m.load()
    summary = defaultdict(lambda:defaultdict(Counter))
    clocks = defaultdict(lambda:defaultdict(list))
    changes = defaultdict(lambda:defaultdict(Counter))
    prepared = Counter()
    runs = {}
    for i,rec in enumerate(m.ARCH.m.source(root)):
        groups = p.source(rec)[1]
        refs = metrics.old.prior.b.reference(rec)
        first = metrics.old.prior.b.firsts(rec,refs)
        pairs,_ = metrics.old.prior.b.groups(refs)
        for mode in v.MODES:
            key = f'r08b/{mode}/{i}/pair'
            forecast = metrics.old.unpack({'masks':locked[key][0]},len(refs))
            job = len(runs)
            data = doc['records'].pop(key)
            lost = tuple(m.ARCH.m.losses(len(refs),mode,i))
            check(data['prepared']==prepared_record[key[5:]]['DistinctStream']['groups'])
            prepared[mode] += data['prepared']
            rows,times,delta = grade(data,groups,lost,job,forecast,refs,first,pairs)
            runs[key] = dict(rows=rows,changes=delta)
            for arm,by_time in times.items():
                for label,samples in by_time.items():
                    clocks[mode+'/'+arm][label].extend(samples)
            for arm,r in rows.items():
                for tag,stats in r.items():
                    summary[mode+'/'+arm][tag].update(stats)
            for arm,tags in delta.items():
                for tag,stats in tags.items():
                    changes[mode+'/'+arm][tag].update(stats)
    check(len(runs)==24 and not doc['records'])
    for label,totals in summary.items():
        check(totals['all']['n']==m.COUNT and totals['first_q1']['n']==28
              and totals['pair_q4']['n']==20 and len(clocks[label]['end'])==5120)
        for q in range(6):
            row = totals['q'+str(q)]
            row.update(passes=metrics.meets(row),risk_ok=int(20*row['excluded']<=row['n']))
    times = {key:{k:metrics.old.summary(vv) for k,vv in by_time.items()}
             for key,by_time in clocks.items()}
    bounds = {}
    criteria = {}
    for mode in v.MODES:
        for new,base in DELTA.items():
            name = mode+'/'+new
            prev = mode+'/'+base
            x,y = summary[name]['all'],summary[prev]['all']
            bounds[name] = {}
            for tag,ties in [('common','tied_common'),('correct','tied_correct')]:
                diff = x[tag]-y[tag]
                bounds[name][tag] = [diff-y[ties],diff+x[ties]]
            u,w = summary[name]['distinct'],summary[prev]['distinct']
            criteria[name] = (
                all(u[k]>w[k] for k in ('issued_in_time','correct','common'))
                and x['common']>=y['common']
                and all(summary[name][f'q{q}']['risk_ok'] for q in range(6)))
    return dict(capture=PIN,score=digest(Path(__file__)),summary=summary,runs=runs,prepared=prepared,
                clocks_ns=times,changes=changes,delta_bounds=bounds,criteria=criteria,
                candidates={arm:all(criteria[k+'/'+arm] for k in v.MODES) for arm in DELTA},
                real_incidents=None,protective_effect=None)


if __name__=='__main__':
    t.save('score219b',run(Path(sys.argv[1])),sys.argv[2:])
