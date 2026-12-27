"""Audit new q1 omissions after the 231D seal. Labels never enter forecasting."""
import json
from pathlib import Path
import sys

import capture232 as h
import score231d as baseline
from capture232 import HERE, check, a, prev, timed, verify_or_write
from phase_request_handler_history import COUNT
from phase_request_order_bands import ordered
from phase_request_set_refine import fixed
from phase_request_unique_continuation import unique, support

DEST = HERE/'cause232.json'


def inspect_run(rec,i,keys,spec,records):
    refs = list(baseline.b.prev.reference(rec))
    rows = prev.decode(records[f'r04/{i}/bursts'])
    clean = prev.decode(records[f'r04/{i}/clean'])
    losses = iter(a.ARCH.m.losses(len(rows),'bursts',i))
    tracker = prev.SupportedContinuation(*spec)
    j = -1
    for at,k,item,status in timed(rec):
        if k is None:
            check(tracker.returned(at,item,status))
            continue
        j += 1
        method,service,kind = item
        check(tracker.compare_at(at,*item)==rows[j])
        if j in keys:
            lane,q,_,onset,_ = refs[j]
            check(q==1 and lane is not None)
            signs = {}
            pairs = {}
            for state,slot,hist in tracker.tracker.open[2]:
                tail = tuple(e[2]%COUNT for e in hist[-4:])
                signs.setdefault(state,[None,None])[slot] = support(tracker.rules,tail,kind)
                pairs.setdefault(state,[None,None])[slot] = ordered(hist,*item)
            chosen = unique(signs.values())
            by_owner = {(pair[lane],None) for pair in pairs.values()}
            check(all(x is not None for x,_ in by_owner))
            opinions = fixed(by_owner,kind,tracker.models)
            yield dict(run=i,position=j,kind=kind,onset=onset,possible_states=len(pairs),
                       chosen_correct=(chosen==lane+1) if chosen else None,
                       clean=clean[j],observed=rows[j],owner_only=opinions)
        check(tracker.closed(None if next(losses) else status))
    check(j+1==len(rows)==len(refs))


def audit(folder):
    data = json.loads(prev.SEAL.read_bytes())
    check(verify_or_write(prev.SEAL,data,False)==h.PREV==baseline.LOCK)
    check(data['pins']==prev.pins())
    spec = h.models()
    cases = []
    for i,rec in enumerate(a.source(folder,'r04')):
        refs = list(baseline.b.prev.reference(rec))
        rows = prev.decode(data['records'][f'r04/{i}/bursts'])
        keys = [j for j,((lane,y,*_),row) in enumerate(zip(refs,rows,strict=True))
                if lane is not None and y==1 and row[0]&2 and not row[3]&2]
        if keys:
            found = list(inspect_run(rec,i,keys,spec,data['records']))
            check(len(found)==len(keys))
            cases.extend(found)
    return dict(control=h.PREV,script=a.c.digest(Path(__file__)),cases=cases)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1])),len(sys.argv)==3))
