"""Finite sample bounds on the 205 two-service description cell only.

Do not deploy as a predictor. A previous server session can span unrelated
tasks. A missing positive event proves nothing about purpose or session state.
Neither bit requires looking at the current response, role, or later events.
"""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import sys

import limits205 as old
from limits205 import HERE, LIMIT, check, digest, save

CELL = (((old.FIRST,), old.AB), True)
PREVIOUS = '4ccc443537192f66be81390eaf5a3c4e842278c8095b976da346275cedd5f1d4'
BITS = {'none':0, 'auth':1, 'flow':2, 'both':3}
# Same 128 artificial second reads as 205. The distribution of prior records
# is hypothetical. The matched assignment rounds 128*(5,8,5)/18 to (36,56,36).
CONTROLS = {
    'no_prior_records': (128,0,0),
    'auth_alone': (0,128,0),
    'matched': (36,56,36),
    'six_prior_records': (122,3,3),
    'seven_prior_records': (121,4,3),
}


def observations(events, tick, lane):
    """Bit 0: a successful registration. Bit 1: a recorded flow.

    Match the resulting session, never the pre-rotation session identity.
    Restrict scope to one run. Nanosecond quantisation matches measure138.
    """
    seen = recent = 0
    age = None
    for event in events:
        if event['source'] not in ('auth','flow'):
            continue
        dt = tick-round(event['received_s']*1_000_000_000)
        if (dt<=0 or not lane or event['server_session_after_id']!=lane or
                event['session_binding_status']!='actual_server_request_session'):
            continue
        bit = 2 if event['source']=='flow' else int(event['success'] is True)
        if bit==1 and (age is None or dt<age):
            age = dt
        if dt<=LIMIT:
            recent |= bit
        else:
            seen |= bit
    return seen,recent,age


def measure(root):
    counts = defaultdict(Counter)
    rows = []
    ages = []
    near = Counter()
    for rec in old.archives.m.source(root):
        raw = old.archives.m.incoming(rec)
        trace = dict(old.descriptions(old.c.r.batches(raw),
                                      [row[1][2][1] for row in raw],
                                      [row[2][1] for row in raw]))
        evidence = [observations(rec['events'],at,request[1]) for at,request,_ in raw]
        refs = old.b.reference(rec)
        first = old.b.firsts(rec,refs)
        check(len(trace)==len(raw)==len(refs))
        for j,row in enumerate(refs):
            if row[3] not in (0,1):
                continue
            flags,recent,age = evidence[j]
            subset = 5 if row[3]==1 and j in first else None
            if subset:
                near[recent] += 1
            if trace[j][1]==CELL:
                check(trace[j][2]==CELL and recent==0)
                counts[flags][row[3]] += 1
                if subset:
                    counts[flags][subset] += 1
                    if age is not None:
                        ages.append(age)
            rows.append((trace[j],row[3],subset))
    return rows,counts,near,ages


def exact(rows,neutral):
    """Optimistic label-aware maximum, identical budgets to limits205.

    Rows are equivalence cells. An ideal assignment can be correct on
    every pure cell. In the split target cell alone, a q1 singleton must
    have positive evidence. An unknown observation cannot itself trigger q1.
    """
    totals = [sum(col) for col in zip(*rows,strict=True)]
    budget = [v//20 for v in totals]
    targets = [(4*v+4)//5 for v in totals]
    mixed = [i for i,row in enumerate(rows) if row[1] and row[0]+sum(row[2:5])]
    check(neutral in mixed and len(mixed)<=10)
    pure = [n-sum(rows[i][j] for i in mixed) for j,n in enumerate(totals)]
    best = [-1]*len(totals)
    feasible = joint = 0
    for choices in product(*[(1,3) if i==neutral else (1,2,3) for i in mixed]):
        right = pure.copy()
        excluded = [0]*len(totals)
        for i,choice in zip(mixed,choices,strict=True):
            for j,count in enumerate(rows[i]):
                label = 2 if j in (1,5) else 1
                right[j] += count*(choice==label)
                excluded[j] += count*(not choice&label)
        if any(a>b for a,b in zip(excluded,budget,strict=True)):
            continue
        if right[0]<targets[0] or right[1]<targets[1]:
            continue
        feasible += 1
        joint += int(all(right[j]>=targets[j] for j in range(6)))
        for j,n in enumerate(right):
            best[j] = max(best[j],n)
    check(feasible>0)
    return dict(first_q1=best[5],q1=best[1],synthetic_second=best[4],
                archive_first=best[5]>=targets[5],joint=bool(joint))


def split(outside,counts,synthetic,mask):
    cells = defaultdict(Counter)
    for flags,row in counts.items():
        cells[flags&mask].update(row)
    for flags,n in zip((0,1,3),synthetic,strict=True):
        if n:
            cells[flags&mask][4] += n
    return outside+[tuple(cells[k][j] for j in range(len(old.COLUMNS)))
                    for k in sorted(cells)]


def report(root):
    check(digest(HERE/'limits205.json')==PREVIOUS)
    previous = old.c.read('limits205')['results']
    rows,counts,near,ages = measure(root)
    rows.extend(old.controls())
    check(set(counts)=={0,1,3})
    check(near==Counter({0:28}))
    answers = {}
    for view in (1,2):
        label = old.VIEWS[view]
        old_result = previous[label+'/with_check']
        outside = old.partition([r for r in rows if r[0][view]!=CELL],view)
        baseline = split(outside,counts,CONTROLS['matched'],0)
        check(old.assess(baseline)['maxima']['archive']==old_result['maxima']['archive'])
        check(old.assess(baseline)['totals']==old_result['totals'])
        for control,synthetic in CONTROLS.items():
            check(sum(synthetic)==128)
            for name,mask in BITS.items():
                sample = split(outside,counts,synthetic,mask)
                result = exact(sample,len(outside))
                answers[f'{label}/{control}/{name}'] = result
    ref = previous['second_only/with_check']
    return dict(archive=old.archives.m.PUBLIC_SHA,columns=old.COLUMNS,
                totals=ref['totals'],limits=ref['limits'],targets=ref['targets'],
                bits=BITS,observed={str(k):dict(q0=v[0],q1=v[1],first_q1=v[5])
                                    for k,v in counts.items()},
                all_first_without_recent_event=near[0],
                first_auth_age_ns_in_cell=[min(ages),max(ages)],
                synthetic_columns=['no_records','auth_only','auth_and_flow'],
                synthetic_controls=CONTROLS,archive_constrained_maxima=answers,
                pins={p.name:digest(p) for p in (Path(__file__),HERE/'limits205.py',
                     HERE/'limits205.json',HERE/'bounds204.py',HERE/'measure138.py')},
                live_delivery=None,task_continuity=None,external_incidents=None)


if __name__=='__main__':
    save('prefix214',report(Path(sys.argv[1])),sys.argv[2:])
