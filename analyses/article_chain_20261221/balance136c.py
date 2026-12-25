"""Retrospective gate on 136B readouts. No new processing time measurement."""
from bisect import bisect_left
from collections import Counter
import json
from pathlib import Path
import sys

import score136b as w
from score136b import b, m, MS, STOP, UNIT, clock, check, save
from prepare135 import read, ref, digest, HERE, LAB
from phase_request_balance import Balance, Count


def service_times(r):
    return sorted(clock(e['received_s']) for e in ref.direct(r).values())


def witness(stamps, cut, delay):
    return Count(cut, bisect_left(stamps, cut*UNIT), cut+delay*MS)


def masked(events, tape, stamps, delay):
    """Assume parallel delivery of service counts with the same fixed delay.
    If no fresh pair of summaries is usable, do not keep a previous match.
    """
    gate = Balance()
    items = iter((at, wire) for at,kind,wire in events if kind == 3)
    result = []
    differences = Counter()
    for ready,at,kind,codes,deadlines in tape:
        if kind == 3:
            when, wire = next(items)
            check(when == at)
            raw = json.loads(wire)
            prefixes = tuple(b.Prefix(*p) for p in raw) if raw else None
            service = witness(stamps,prefixes[0].through,delay) if raw else None
            gate.publish(at,prefixes,service)
            if raw:
                differences[str(service.count - sum(p.count for p in prefixes))] += 1
        updated = gate.filter(at,codes[0],codes[-1])
        result.append((ready,at,kind,[*codes[:-1],updated],deadlines))
    check(gate.valid and next(items,None) is None)
    return result, differences


def controls(rows):
    counts = {f:Counter() for f in ('clean','client','both')}
    for profile in ('nominal','higher_legit','slower_agent'):
        subset=[(i,r) for i,r in enumerate(rows) if r['profile']==profile and r['scenario']==0]
        check(len(subset)==12)
        for (i,r),(_,other) in zip(subset,subset[1:]+subset[:1],strict=True):
            left,a=m.line_times(r)
            right,d=m.line_times(other)
            check(not a and not d and all(t['state']==0 for x in (r,other) for t in x['truth']))
            shift=400*MS
            clean=[(t+shift,v) for t,v in right if t+shift<STOP]
            source=[t+shift*UNIT for t in service_times(other)]
            check(clean[1][0]*UNIT < source[2] <= clean[2][0]*UNIT)
            frames=[m.old.Snapshot(t,t+1,0,0,0) for t in range(0,STOP,50*MS)]
            for fault,stats in counts.items():
                lines=[left,clean.copy()]
                server=source.copy()
                if fault!='clean':
                    del lines[1][2]
                if fault=='both':
                    del server[2]
                events,_=b.records(lines,frames,'single',('clear',1),i,[1]*959)
                _,costs,_=b.replay(events)
                _,_,out=b.replay(events,[1]*len(costs))
                after,_=masked(events,out,sorted(service_times(r)+server),1)
                stats['n']+=1
                stats['joint']+=w.alarms(out).get('joint',0)
                stats['filtered']+=w.alarms(after).get('joint',0)
    return counts


def summarize(rows, part, folder, mode):
    stem=b.name(part,mode)
    seal,tape=m.old.sealed(stem+'_trace','pins136b')
    pin,series=b.sources(folder,part,mode)
    previous=read(stem+'_result')
    check(tape['meta']==b.meta(part,mode,pin) and previous['tape']==seal)
    tables=[w.Table() for case in b.CASES]
    counts=[Counter() for case in b.CASES]
    for i,(r,snaps,entries) in enumerate(zip(rows,series,tape['runs'],strict=True)):
        lines=m.line_times(r)
        stamps=service_times(r)
        obs=w.observations(r)
        for k,(case,saved) in enumerate(zip(b.CASES,entries,strict=True)):
            durations,costs=m.old.m.unpack(saved[1])
            events,_=b.records(lines,snaps,mode,case,i,durations)
            sig,_,out=b.replay(events,costs)
            check(sig==saved[0])
            updated,diff=masked(events,out,stamps,case[1])
            counts[k].update(diff)
            tables[k].add(r,obs,updated)
    result={}
    for case,table,balance in zip(b.CASES,tables,counts,strict=True):
        name=case[0]+str(case[1])
        before=previous['cases'][name]
        summary=table.summary(part)
        row=dict(delivered=balance,clock={},pairs={},delay=summary['delay']['joint'],
                 alarms=summary['alarms']['joint'])
        for axis in ('http','grid'):
            key=axis+'/joint'
            check(summary['totals'][axis+'/base']==Counter(before['totals'][axis+'/base']))
            was=Counter(before['totals'][key])
            now=summary['totals'][key]
            removed={x:was[x]-now[x] for x in ('ok','wrong')}
            check(min(removed.values())>=0 and sum(removed.values())==now['unknown']-was['unknown'])
            cells={j:v for j,v in summary['groups'].items() if j.startswith(key+'/')}
            row['clock'][axis]=dict(before=was,after=now,removed=removed,groups=cells,
                passed=summary['passed'][key],onset=summary['totals'][key+'/onset'])
        for pair in w.PAIR_TYPES:
            row['pairs'][pair]=summary['pairs']['joint/'+pair]
        result[name]=row
        print(stem,name,balance,row['clock']['http']['removed'],row['clock']['grid']['removed'],flush=True)
    return dict(tape=seal,cases=result)


def run(folder, mode, flags):
    data=dict(mode=mode,method=digest(LAB/'phase_request_balance.py'),scorer=digest(HERE/'balance136c.py'))
    for part in ('test','r06'):
        rows=b.partition(folder,part)
        if part=='r06' and mode=='single':
            data['controls']=controls(rows)
            print(data['controls'],flush=True)
        data[part]=summarize(rows,part,folder,mode)
    save('balance136c_'+mode,data,flags)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    check(flags in ([],['--write']) and mode in m.old.STREAM)
    run(Path(folder), mode, flags)
