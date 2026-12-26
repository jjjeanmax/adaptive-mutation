"""Passive r08b timing ceilings for a hypothetical A-to-B witness.

Run here with python -B -E -S horizon216.py ROOT, where ROOT is the prepared
r08b directory with private_runs. Add --write only for exclusive first creation.
Times are exact differences of archived decimal stamps, in score135 units.
Aggregate output only. No estimator, incident inference or measured delivery.
"""
from collections import Counter
from pathlib import Path
import sys

from prefix214 import CELL, old
from limits205 import HERE, check, digest, save
from score138 import clock, UNIT, reference
from score200 import WINDOW, firsts


def candidates(previous, b):
    """Previous pairs (server record, client return). No phase or actor input.

    The client-side time can only be checked in hindsight. B supplies request
    metadata and request times only. No B status or completion enters the test.
    """
    if b['method']!='GET' or not b['server_session_before_id']:
        return []
    found = []
    for a,returned in previous:
        if (a['server_session_after_id']==b['server_session_before_id']
            and a['target']!=b['target'] and a['method']=='GET'
            and a['status']==200 and a['path'] in ('/','/info')
            and 0<clock(b['received_s'])-clock(a['received_s'])<=WINDOW
            and returned<clock(b['occurred_s'])):
            found.append((a,returned))
    return found


def select(rec):
    """Within a single run. Keep every earlier record, including tied A rows."""
    raw = old.archives.m.incoming(rec)
    trace = dict(old.descriptions(old.c.r.batches(raw),
                                  [row[1][2][1] for row in raw],
                                  [row[2][1] for row in raw]))
    returns = {c['actual_response_binding']['request_id']:clock(c['time_s'])
               for c in rec['clients']}
    check(len(returns)==len(rec['clients']))
    prior,rows = [],[]
    for b in rec['events']:
        if b['source']!='http' or b['target']=='peer' or b['received_s']>=24:
            continue
        j = len(rows)
        check(raw[j][1][0]==b['request_id'])
        rows.append((b,candidates(prior,b),trace[j][1]==CELL))
        prior.append((b,returns[b['request_id']]))
    check(len(raw)==len(rows))
    return rows


def signature(a,b):
    # No identifiers, actor names, future response attributes or phase.
    return (a['target'],a['path'],a['method'],a['status'],
            b['target'],b['path'],b['method'])


def paired(first,normal):
    shared = first.keys() & normal.keys()
    return dict(shared_descriptions=len(shared),
                first_q1=sum(first[k] for k in shared),
                regular_q0=sum(normal[k] for k in shared),
                possible_pairs_without_replacement=sum((first & normal).values()))


def ceiling(slacks, target):
    """Uniform hypothetical lag from A return to delivered witness, before B.

    For a positive integral target the selected slack is an exclusive upper
    bound. Ties at that boundary cannot count as early delivery.
    """
    check(0<target<=len(slacks) and min(slacks)>0)
    threshold = sorted(slacks,reverse=True)[target-1]
    return dict(target=target,min=min(slacks),max=max(slacks),
                lag_strictly_below=threshold,
                at_boundary=sum(t>threshold for t in slacks),
                one_tick_below=sum(t>=threshold for t in slacks))


def report(root):
    check(WINDOW==250_000_000*UNIT)
    counts = {name:Counter() for name in ('first_q1','regular_q0','other_q0')}
    matched = {'first_q1':Counter(),'regular_q0':Counter()}
    slacks = []
    phase = Counter()
    for rec in old.archives.m.source(root):
        rows = select(rec)
        # Now and only now join labels, phase edges and B return times.
        refs = reference(rec)
        first = firsts(rec,refs)
        edges = [clock(z['time_s']) for z in rec['truth']]+[clock(rec['observation_end_s'])]
        check(len(rows)==len(refs))
        for j,(b,found,cell) in enumerate(rows):
            at,due,actor,q,_,_,_,phase_index,_,returned = refs[j]
            if j in first and q==1:
                group = 'first_q1'
            elif q==0:
                group = 'regular_q0' if actor=='legit' else 'other_q0'
            else:
                continue
            s = counts[group]
            one = len(found)==1
            s.update(total=1,reads=int(b['method']=='GET'),any_A=int(bool(found)),
                     unique_A=int(one),multiple_A=int(len(found)>1),
                     in_214=int(cell),in_214_unique=int(one and cell),
                     B_return_tied=int(returned==at),positive_after_B=int(at<due),
                     unique_positive_after_B=int(one and at<due))
            if one and group in matched:
                matched[group][signature(found[0][0],b)] += 1
            if group!='first_q1':
                continue
            start = first[j]
            stop = min(edges[phase_index+1],edges[-1])
            check(at==clock(b['occurred_s']) and start<at<stop)
            phase.update(B_before_phase_limit=int(at<start+WINDOW),
                         B_before_change=int(at<stop))
            if one:
                a,done = found[0]
                seen = clock(a['received_s'])
                slacks.append(at-done)
                phase.update(A_return_on_boundary=int(done==start),
                             A_received_before_boundary=int(seen<start),
                             A_received_on_boundary=int(seen==start),
                             A_received_after_boundary=int(seen>start),
                             available_window_before_B=int(max(done,start)<min(at,start+WINDOW,stop)),
                             positive_after_B=int(at<min(due,start+WINDOW,stop)))
    check(counts['first_q1']['total']==28 and counts['regular_q0']['total']==4319
          and counts['other_q0']['total']==18)
    check(phase['available_window_before_B']==len(slacks)==phase['A_return_on_boundary'])
    return dict(archive=old.archives.m.PUBLIC_SHA,counts=counts,phase=phase,
                unique_pairs=paired(matched['first_q1'],matched['regular_q0']),
                ticks_per_ns=UNIT,window_ticks=WINDOW,
                before_B=ceiling(slacks,(4*counts['first_q1']['total']+4)//5),
                lookback='0 < B.received - A.received <= 250 ms, client A return < B.occurred',
                lag='client A return to hypothetical delivery strictly before B.occurred '
                    '(B.occurred equals B.received for all first q1)',
                phase_limit='strictly before next change, horizon and phase start + 250 ms',
                after_B='strictly before B return, B.received + 250 ms, next change and horizon',
                pairing='unique A only, same A and B services, request paths and methods, A status',
                limitation='same session does not establish task continuity or use, counts only',
                task_link=None,actual_use=None,actual_delivery=None,external_incidents=None,
                pins={p.name:digest(p) for p in (Path(__file__),HERE/'prefix214.py',
                      HERE/'limits205.py',HERE/'measure138.py',HERE/'score135.py',
                      HERE/'score138.py',HERE/'score200.py',HERE/'handover144.py')})


if __name__=='__main__':
    save('horizon216',report(Path(sys.argv[1])),sys.argv[2:])
