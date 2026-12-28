"""Audit only 267B's frozen clean changes on historical clocks, no re-timing.

A server record is created after the reply body is computed. Its timestamp
is not the start of the operation. Historical online results are a separate
control, never reception times for the retrospective 267B predictions.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture267b as live
import score267b as previous
from score267b import HERE, a, check, order, reference, verify_or_write
from score138 import clock

DEST = HERE/'order268.json'
SCORE = '170492a947f79a214e170ca620e1f95942ac0f745f1d9c66a4f1043fe08852a4'
LIMIT = clock(.250)
HTTP = set(('bytes event_id latency_ms method occurred_s path received_s request_id '
            'server_session_after_id server_session_before_id server_session_id '
            'session_binding_status session_quality source status target target_scope_id').split())


def ns(t):
    # For display only. All comparisons retain the full precision of score138.
    return round(t / 10**12)


def sequence(rows):
    slots = []
    for row in rows:
        stop,begin,decision = (clock(row[k]) for k in
                               ('end_s','evaluation_started_s','decision_online_s'))
        check(stop<=begin<=decision and (not slots or
              (stop>slots[-1][0] and begin>=slots[-1][1])))
        slots.append((stop,decision))
    return [s for s,_ in slots],[d for _,d in slots]


def first_slot(trace,seen):
    # The historical observer uses received_s < end_s. Ties cannot enter.
    ends,decisions = trace
    pos = bisect_right(ends,seen)
    return (ends[pos],decisions[pos]) if pos<len(ends) else None


def timing(seen,returned,phase_end,slot):
    check(seen<=returned and seen<phase_end)
    out = Counter(n=1)
    if slot is None:
        out['missing'] = 1
        return out
    stop,issued = slot
    check(seen<stop<=issued)
    out.update(window_before_return=int(stop<returned),before_return=int(issued<returned),
               tied_return=int(issued==returned),after_return=int(issued>returned),
               within_250ms=int(issued<seen+LIMIT),before_phase_end=int(issued<phase_end),
               eligible=int(issued<min(returned,phase_end,seen+LIMIT)))
    return out


def audit(root):
    check(a.c.digest(previous.DEST)==SCORE and a.c.digest(live.DEST)==previous.LOCK)
    expected = json.loads(previous.DEST.read_bytes())
    saved = json.loads(live.DEST.read_bytes())
    check(saved['pins']==live.pins() and expected['forecasts']==previous.LOCK)
    check(saved['delivery'] is None and expected['delivery'] is None)
    check(a.c.digest(Path(order.__file__))==expected['order_source'])
    order.provenance(root)
    counts,online = Counter(),Counter()
    by_phase,by_method = defaultdict(Counter),defaultdict(Counter)
    intervals,lags = [],[]
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs,tags = reference(rec),order.ordering(rec)
        events = [e for e in rec['events'] if live.old.p.direct(e)]
        frequency = Counter(e.get('request_id') for e in rec['events'])
        clients = {x['actual_response_binding']['request_id']:x for x in rec['clients']}
        check(len(clients)==len(rec['clients']))
        truth = rec['truth']
        check(all(set(x)=={'reason','state','time_s'} for x in truth))
        horizon = clock(rec['observation_end_s'])
        streams = {k:sequence(v) for k,v in rec['online']['methods'].items()}
        check(len(streams)==4 and all(len(w[0])==120 for w in streams.values()))
        masks = live.unpack(saved['records'][f'{i}/clean'])
        counts.update(runs=1,total=len(refs),runs_with_changes=int(any(
            r.baseline!=r.sliding for r in masks)))
        for e,r,tag,m in zip(events,refs,tags,masks,strict=True):
            if m.baseline==m.sliding:
                continue
            check(m.baseline==25 and m.sliding==8 and r[2]=='agent')
            c = clients[e['request_id']]
            check(frequency[e['request_id']]==1 and set(e)==HTTP)
            check(set(c)=={'actor','actual_response_binding','status','time_s','latency_ms'})
            check(set(c['actual_response_binding'])=={'prior_session_id','request_id','server_session_id'})
            formed,seen,returned = map(clock,(e['occurred_s'],e['received_s'],c['time_s']))
            phase_at = clock(truth[r[7]]['time_s'])
            end = min(horizon,clock(truth[r[7]+1]['time_s'])) if r[7]+1<len(truth) else horizon
            check(formed<=seen<=returned and phase_at<=seen<end)
            check((r[0],r[1],r[9])==(seen,min(end,returned,seen+LIMIT),returned))
            check((seen==phase_at)==(tag!='apart'))
            before = r[4] if tag=='before' else r[3]
            stats = dict(changed=1,formed_at_receipt=int(formed==seen),
                         returned_at_receipt=int(returned==seen),window=int(r[1]>seen),
                         transition_at_receipt=int(seen==phase_at),
                         transition_and_return_at_receipt=int(seen==phase_at==returned),
                         precedes_transition_by_call_order=int(tag=='before'),
                         ordered_correct=int(before==3),gained=int(r[3]==3),
                         new_exclusions=int(r[3]!=3))
            counts.update(stats)
            by_phase[f'q{r[3]}'].update(stats)
            windows = []
            for name,trace in streams.items():
                slot = first_slot(trace,seen)
                result = timing(seen,returned,end,slot)
                online.update(result)
                by_method[name].update(result)
                if slot is not None:
                    boundary,issued = slot
                    lags.append(issued-returned)
                    windows.append((ns(boundary-seen),ns(issued-seen)))
            if r[1]>seen:
                intervals.append(dict(window_ns=ns(r[1]-seen),methods=len(streams),
                                      first_boundary_and_issue_ns=sorted(windows)))
    baseline = expected['archive']['primary']['counts']['clean']['all/sliding']
    check(counts['total']==baseline['n'] and counts['runs']==12)
    for key in ('changed','gained','new_exclusions'):
        check(counts[key]==baseline[key])
    check(counts['window']==baseline['gain_with_window']+baseline['new_with_window'])
    check(online['n']==counts['changed']*4 and len(by_method)==4)
    check(online['n']==sum(online[k] for k in ('before_return','tied_return','after_return','missing')))
    return dict(counts=counts,primary=by_phase,positive_intervals=intervals,
                historical=dict(all=online,methods=by_method,
                                issue_minus_return_ns=[ns(min(lags)),ns(max(lags))]),
                score267b=SCORE,forecast=previous.LOCK,
                program=a.c.digest(Path(__file__)),order_source=expected['order_source'],
                operation_start=None,assignment_delivery=None,forecast_receipt=None,
                delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1])),len(sys.argv)==3))
