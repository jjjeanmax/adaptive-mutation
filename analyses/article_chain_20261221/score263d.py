"""Tally both policies from the frozen delivery archive only."""
from collections import Counter, defaultdict
from statistics import median
import json
from pathlib import Path
import sys
from score263c import HERE, LOCK, on_time, b

TIMING = '40dac26b40393a68d8703f38a7bf9efba07bbbc9afb35d8157561b74ded421e5'


def run(rows, labels):
    times = defaultdict(list)
    totals = defaultdict(Counter)
    paired = defaultdict(dict)
    for x,y,mode,policy,cost,trace,uses,end,total in rows:
        key = x,y,mode
        b.check(policy not in paired[key] and total==8355840)
        changed = labels[x]!=labels[y]
        first = uses[0][2]
        answered = [u for u in uses if u[2]!='unknown']
        applied = next((u[1] for u in answered if u[2]==labels[y]),None)
        success = applied is not None and on_time(applied,end)
        error = any(u[2]!=labels[y] for u in answered)
        stale = False
        for cut,t,answer,status,mask in answered:
            stale |= not any(pkt and pkt[:2]==[2,'work'] and pkt[2]==answer
                             and pkt[-1] and received<=cut<=t for pkt,received in trace)
        paired[key][policy] = success
        for tag in ('all','change' if changed else 'unchanged'):
            name = '/'.join((mode,tag,policy))
            totals[name].update(n=1,correct=int(applied is not None),timely=int(success),
                                wrong=int(error),stale=int(stale),first_unknown=int(first=='unknown'),
                                unresolved=int(not answered))
        times[mode+'/'+policy+'/prep'].append(cost)
        times[mode+'/'+policy+'/sum'].append(end)
        times[mode+'/'+policy+'/first'].append(uses[0][1])
        if applied is not None:
            times[mode+'/'+policy+'/correct'].append(applied)
    pairs = defaultdict(Counter)
    for (x,y,mode),values in paired.items():
        b.check(set(values)=={'immediate','batch'})
        before,after = values['batch'],values['immediate']
        tag = 'both' if before and after else 'loss' if before else 'gain' if after else 'neither'
        for part in ('all','change' if labels[x]!=labels[y] else 'unchanged'):
            pairs[mode+'/'+part][tag]+=1
    return dict(pairs=pairs,totals=totals,ns={k:[min(v),median(v),max(v)] for k,v in times.items()})


def score(folder):
    groups,_ = b.samples(folder,HERE/'forecasts263c.json',LOCK)
    raw = (HERE/'timing263d.json').read_bytes().replace(b'\r\n',b'\n')
    b.check(b.sha(raw)==TIMING)
    rows = json.loads(raw)['rows']
    b.check(len(rows)==1032)
    labels = {row[0]:row[4] for group in groups.values() for row in group}
    return dict(run(rows,labels),corporate=None,phases=None,seal=LOCK,measurement=TIMING)


if __name__=='__main__':
    b.check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    b.save(score(Path(sys.argv[1])),HERE/'score263d.json',len(sys.argv)==3)
