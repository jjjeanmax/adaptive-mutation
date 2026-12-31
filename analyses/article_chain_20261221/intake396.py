"""Additional replay of previously recorded job times; no external queries."""
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
from phase_attempt_intake import Intake
from actor396b import attempts, MARKED, DELAYS, any_true


def read(name):
    return json.loads((HERE/(name+'.json')).read_text('utf8'))


def need(v):
    if not v:
        raise ValueError('check failed')


def replay(rows, change, delta):
    events = []
    for r in rows:
        (active,closed), = r.intervals
        events.extend([(r.start,0,'queued',r.key,None),(active,1,'active',r.key,None),
                       (closed,2,'closed',r.key,None)])
        if change.get(r.key) is not None:
            events.append((r.start+delta,3,'change',r.key,change[r.key]))
    observer = Intake()
    for t,_,k,key,value in sorted(events):
        observer.receive(t,k,key,value)
    need(not observer.open and len(observer.notes)==len(rows))
    return observer.notes


def check():
    rows = attempts(read('jobs296')['jobs'])
    orig = read('actor396b')
    need(len(rows)==31 and all(len(r.intervals)==1 for r in rows))
    need(orig['same_marked_trigger'] is False and orig['marked']['changed']['signal']==1)
    # For post-hoc bounds only. The original run cards were not archived.
    # Run 1's retry changed initiator; run 2 did not. No unrecorded
    # per-background identities are inferred, even where a card was available.
    known = dict(zip(MARKED,(True,False)))
    pairs, stats = [],{}
    for delta in DELAYS:
        audit = replay(rows, known, delta)
        for r in rows:
            at = r.intervals[0][0]
            prev = tuple(sorted(x.key for x in rows if x.key[0]!=r.key[0] and
                                x.intervals[0][0]<r.start<x.intervals[0][1]))
            live = tuple(sorted(x.key for x in rows if x.key[0]!=r.key[0] and
                                x.intervals[0][0]<at<x.intervals[0][1]))
            note = audit[r.key]
            need(note.prior_overlap == prev and note.active_overlap == live)
            def visible(k):
                item, = [a for a in rows if a.key==k]
                return known.get(k) if item.start+delta<at else None
            need(note.review is any_true([visible(x) for x in (r.key,)+prev]))
            need(not note.automatic_defender_action_authorized)
            if delta==0 and prev:
                first, = [a for a in rows if a.key in prev]
                pairs.append(dict(marked=r.key in MARKED, queued_after=r.start-first.start,
                                  waiting=at-r.start, idle=at-first.intervals[0][1],
                                  previous_attempt=first.key[1], now_attempt=r.key[1]))
        def counts(values):
            return [values.count(v) for v in (True,False,None)]
        alerts = [audit[k] for k in MARKED]
        stats[str(delta)] = dict(history=counts([n.review for n in alerts]),
            concurrent=counts([any_true([n.own_change,n.live_change]) for n in alerts]),
            peer=counts([n.prior_change for n in alerts]))
    need(len(pairs)==2 and all(x['idle']>0 for x in pairs))
    need(sum(bool(v.active_overlap) for v in audit.values())==0)
    # Derive content-only bounds using all available aggregates at zero lag.
    # With immediate arrival the same prior-overlap predicate is evaluated
    # on exactly the same attempt keys at queue time and at claim time.
    b = orig['background']['either_0s']
    need(b['unknown']+b['signal']+b['no_signal']==29 and b['signal']==0)
    # Simpler fallback uses only presence of a retry, independent of cards.
    by_group={}
    for name in ('background','marked'):
        part = [r for r in rows if (r.key in MARKED)==(name=='marked')]
        by_group[name] = {field:sum(function(audit[x.key]) for x in part) for field,function in (
            ('overlap', lambda x: bool(x.prior_overlap)), ('now',lambda x: bool(x.active_overlap)),
            ('retry', lambda x: x.attempt[1]>1),
            ('either_retry',lambda x: x.attempt[1]>1 or any(k[1]>1 for k in x.prior_overlap)))}
    return dict(order=['signal','no_signal','unknown'], marked=stats, pairs=pairs, counts=by_group,
                background_at_zero_range=[b['signal'],b['signal']+b['unknown']])


if __name__ == '__main__':
    data=check()
    path=HERE/'intake396.json'
    if path.exists():
        need(read('intake396')==data)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    print(data)
