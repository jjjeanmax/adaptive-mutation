"""Audit producer ordering, nonblocking application and all issued and used masks."""
from collections import defaultdict, Counter
from pathlib import Path
import sys

import live211b as m
from live211b import p, t, v, digest, check, HERE, ALL, LIMIT, SIZE, ARMS
import score208b as metrics

PIN = '3ed78c220d50651e180b3fa71a9731efd0a644f2433410521818dec277f7c259'
TIMES = ('dispatch','issued','sent','closed','began','made','ready','sampled','chosen',
         'read','use','end','end_minus_control','selection_minus_control_read')


def parse(row,job,g):
    check(len(row)==39 and all(type(x) is int for x in row))
    result = {}
    for i,arm in enumerate(m.ORDERS[(job+g)%6]):
        block = row[i*13:i*13+13]
        dispatch,issued,sent,closed,began,made,ready,sampled,chosen,read,use,end,ok = block
        check(0<=dispatch<=issued<=sent<=closed)
        check(0<=began<=made<=ready<=sampled<=chosen<=read<=use<=end)
        check(ok in (0,1) and (not ok or issued<=sampled and chosen<LIMIT))
        if arm=='control':
            check(not ok and dispatch==closed)
        result[arm] = block
    return result


def verify(rec,groups,job,forecasts):
    trace = t.unpack(rec['trace'])
    selected = defaultdict(list)
    windows = defaultdict(list)
    by_group = defaultdict(list)
    extra = defaultdict(Counter)
    n = len(forecasts['baseline'])
    check(0<len(trace)==len(groups) and set(forecasts)==set(ARMS[1:]))
    check(rec['emitted']=={arm:v.m.p.coded(x) for arm,x in forecasts.items()})
    for g,((_,batch),row) in enumerate(zip(groups,trace,strict=True)):
        table = parse(row,job,g)
        ref = table['control']
        for arm,b in table.items():
            dispatch,issued,sent,closed,began,made,ready,sampled,chosen,read,use,end,ok = b
            by_group[arm].append((*b[:12],end-ref[11],chosen-ref[9]))
            for j,_,_ in batch:
                check(j==len(selected[arm]))
                used = forecasts[arm][j] if ok else ALL
                selected[arm].append(used)
                windows[arm].append((bool(ok),chosen<read and chosen<LIMIT,chosen<ref[9]))
                if arm!='control':
                    extra[arm].update(n=1,available=ok,before_start=int(issued<began),
                        issued_at_start=int(issued==began),
                        issued_before_ready=int(issued<ready),
                        on_time=int(ok and chosen<read),tied=int(ok and chosen==read),
                        on_time_before_control=int(ok and chosen<read and chosen<ref[9]),
                        missing_late_issue=int(not ok and issued>=ready),
                        missing_already_sent=int(not ok and sent<ready))
    check(set(rec['applied'])==set(rec['ledger'])==set(ARMS))
    for arm,values in selected.items():
        check(len(values)==n and v.m.p.coded(values)==rec['applied'][arm]
              and metrics.ledger(values,SIZE)==rec['ledger'][arm])
    return selected,windows,by_group,extra


def run(root):
    check(digest(HERE/'live211b.json')==PIN)
    doc = p.c.read('live211b')
    check(doc['pins']==m.pins())
    _,locked = m.load()
    counters = defaultdict(lambda:defaultdict(Counter))
    clocks = defaultdict(list)
    breakdown = defaultdict(Counter)
    by_run = {}
    n = 0
    for i,rec in enumerate(m.ARCH.m.source(root)):
        groups = p.source(rec)[1]
        refs = metrics.old.prior.b.reference(rec)
        first = metrics.old.prior.b.firsts(rec,refs)
        pairs,_ = metrics.old.prior.b.groups(refs)
        for mode in v.MODES:
            key = f'r08b/{mode}/{i}/pair'
            forecasts = {arm:metrics.old.unpack({'masks':locked[key][col]},len(refs))
                         for arm,col in (('baseline',0),('conditional',3))}
            used,windows,samples,extra = verify(doc['records'].pop(key),groups,n,forecasts)
            for k,vals in samples.items():
                clocks[mode+'/'+k].extend(vals)
            for arm,x in forecasts.items():
                label = mode+'/'+arm
                breakdown[label].update(extra[arm])
                row = metrics.score(used[arm],windows[arm],x,refs,first,pairs)
                for j,r in enumerate(refs):
                    seen,strict,paired = windows[arm][j]
                    for tag in ('all','q'+str(r[3])):
                        row[tag].update(available_before_read=int(seen and strict),
                                        available_before_control=int(seen and strict and paired))
                for tag,stats in row.items():
                    if tag.startswith('q'):
                        stats.update(runs=1,pass_runs=metrics.meets(stats),
                            paired_pass_runs=int(5*stats['strict']>=4*stats['n'] and
                                                 20*stats['excluded']<=stats['n']))
                    counters[label][tag].update(stats)
                by_run[key+'/'+arm] = dict(row)
            n += 1
    check(n==24 and not doc['records'])
    for label,totals in counters.items():
        check(totals['all']['n']==m.COUNT and totals['first_q1']['n']==28
              and totals['pair_q4']['n']==20 and len(clocks[label])==5120)
        check(breakdown[label]['available']==totals['all']['selected']
              and breakdown[label]['on_time']==totals['all']['available_before_read'])
        for q in range(6):
            row = totals['q'+str(q)]
            row.update(passes=metrics.meets(row),
                       paired_passes=int(5*row['strict']>=4*row['n'] and 20*row['excluded']<=row['n']))
    times = {key:dict(zip(TIMES,map(metrics.old.summary,zip(*samples,strict=True)),strict=True))
             for key,samples in clocks.items()}
    return dict(capture=PIN,summary=counters,clocks_ns=times,details=breakdown,runs=by_run,
                real_incidents=None,protective_effect=None)


if __name__=='__main__':
    t.save('score211b',run(Path(sys.argv[1])),sys.argv[2:])
