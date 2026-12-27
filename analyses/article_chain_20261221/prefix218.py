"""Audit only. No estimator input from the client, the reference or B outcomes.

Run python -B -E -S prefix218.py ROOT in this folder with the pinned r08b
archive directory. Only --write on initial creation. No individual identifiers
or operation paths in output. Never use program order to produce forecasts.
"""
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
import sys

import horizon216 as h
import reference_order146 as order
import score206 as frozen
from prefix214 import observations
from handover144 import segments
from horizon216 import clock, check, digest, save, HERE, WINDOW


def earlier(calls):
    """Candidates by collector acceptance only. No current outcome in the selected input.

    Extract approved A fields only after the current view has been selected.
    Entirely tied registrations cannot see one another. Keep a second
    projection for the previous 216 client-side filter, applied offline.
    """
    by_line = defaultdict(list)
    result = []
    for b in calls:
        lane = b['server_session_before_id']
        tick = clock(b['received_s'])
        options = []
        if lane and b['method']=='GET':
            for stamp, index, desc, quality in by_line[lane]:
                if 0 < tick-stamp <= WINDOW and desc[0]!=b['target']:
                    key = desc + (b['target'],b['path'],b['method'])
                    options.append((index, key, quality))
        result.append(options)
        if b['method']=='GET' and b['status']==200 and b['path'] in ('/','/info'):
            q = b['session_quality']
            check(q in ('authenticated_session','anonymous_session'))
            desc = (b['target'],b['path'],b['method'],b['status'])
            by_line[b['server_session_after_id']].append(
                (tick,len(result)-1,desc,q=='authenticated_session'))
    return result


def two_views(rec, refs, tags):
    strict = h.firsts(rec,refs)
    primary = {j for j in strict if refs[j][3]==1}
    revised = set()
    for part in segments(rec,refs,Counter()):
        if part.phase==1:
            k = next(i for i in part.calls if refs[i][0]>part.start or tags[i]=='after')
            check(refs[k][3]==1 and tags[k]!='before')
            revised.add(k)
    check(len(primary)==len(revised))
    return dict(strict=primary, ordered=revised)


def span(totals, b, row, prev):
    """x = handler timer start, u = service duration, h = HTTP event emission.

    For sequential requests by the same actor only, previous client log
    p <= x <= h. Conditional x <= h-u assumes duration clocks are comparable.
    A reversed numeric bound is counted, never clipped or used to label.
    """
    htime = clock(b['occurred_s'])
    at, due = row[:2]
    elapsed = Decimal(str(b['latency_ms'])) * 10**18
    check(elapsed.is_finite() and elapsed>=0 and prev<=htime<=at)
    upper = htime-int(elapsed)
    totals.update(n=1, return_tied=int(row[-1]==at), slack=int(at<due),
                  event_to_accept_tied=int(at==htime),
                  previous_return_tied=int(prev==htime),
                  duration_positive=int(elapsed>0),
                  duration_upper_below_previous=int(upper<prev),
                  duration_reversed_untied=int(upper<prev<htime),
                  duration_upper_equals_previous=int(upper==prev),
                  duration_upper_above_previous=int(upper>prev))


def add_pair(bins, group, options, signals, masks):
    counts = bins['population'][group]
    counts['all'] += 1
    if len(options)!=1:
        counts['missing' if not options else 'multiple'] += 1
        return
    _, key, quality = options[0]
    auth, flow = bool(signals&1),bool(signals&2)
    counts['one'] += 1
    counts['authenticated' if quality else 'anonymous'] += 1
    counts['different_from_prior_auth'] += int(quality!=auth)
    for name,extra in (('description',()), ('quality',(quality,)),
                       ('auth_flow',(auth,flow)), ('all',(quality,auth,flow))):
        bins[name][group][key+extra] += 1
    # Deliberately optimistic. Even a hidden resource is granted in full.
    for mode,mask in masks.items():
        bins['description_mask_'+mode][group][key+(mask,)] += 1
        bins['quality_mask_'+mode][group][key+(quality,mask)] += 1
        bins['all_mask_'+mode][group][key+(quality,auth,flow,mask)] += 1


def limits(table, controls, masked):
    """Oracle bound at 5% of the original matched routine set or less.

    Each shared cell given a q1 singleton spends its full routine size.
    Hidden descriptions are supplied for free and other phases ignored.
    """
    active, routine = table['first'], table['routine']
    shared = active.keys() & routine.keys()
    current = sum(routine[k] for k in shared)
    check(current<=controls)
    budget = min(controls//20,current//20)
    overlap = sum(active[k] for k in shared)

    def best(eligible):
        candidates = active.keys() & eligible
        free = sum(active[k] for k in candidates-shared)
        gains = [0]*(budget+1)
        for k in candidates & shared:
            for i in range(budget,routine[k]-1,-1):
                gains[i] = max(gains[i],gains[i-routine[k]]+active[k])
        return free+max(gains)

    single = best(active.keys())
    result = dict(cells=len(shared), first_overlap=overlap,
                  routine_overlap=current, original_matched_controls=controls,
                  budget=budget, support_pairs=sum((active & routine).values()),
                  ceiling_with_free_unmatched=28-sum(active.values())+single,
                  ceiling_single_A_only=single,
                  groups=sorted([routine[k],active[k]] for k in shared))
    if masked:
        result['ceiling_single_A_keep_exclusions'] = best({k for k in active if k[-1]&2})
    return result


def replay(root):
    order.provenance(root)
    records,_,_ = frozen.verified()
    stats = defaultdict(Counter)
    periods = defaultdict(Counter)
    overlap = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    changes = Counter()
    for run,rec in enumerate(h.old.archives.m.source(root)):
        calls = [e for e in rec['events'] if e['source']=='http'
                 and e['target']!='peer' and e['received_s']<24]
        check(all(b['session_binding_status']=='actual_server_request_session' for b in calls))
        opts = earlier(calls)
        flags = [observations(rec['events'],round(b['received_s']*10**9),
                              b['server_session_before_id'])[:2] for b in calls]
        masks = {mode:frozen.predictions(records[f'{mode}/{run}/pair'],len(calls))
                 for mode in frozen.v.MODES}
        # Only from here may we inspect the label-side archive and client logs.
        refs = h.reference(rec)
        tags = order.ordering(rec)
        views = two_views(rec,refs,tags)
        changes.update(runs=1, changed=len(views['strict']-views['ordered']),
                       shared=len(views['strict'] & views['ordered']))
        previous = defaultdict(int)
        for j,(b, row, options) in enumerate(zip(calls,refs,opts,strict=True)):
            actor = row[2]
            prev = previous[actor]
            previous[actor] = row[-1]
            span(periods['archive'],b,row,prev)
            span(periods['archive_'+actor],b,row,prev)
            filtered = [a for a in options if refs[a[0]][-1]<clock(b['occurred_s'])]
            check(all(refs[k][2]==actor and refs[k][-1]<=prev
                      for k,_,_ in options))  # retrospective consistency only
            for name,positions in views.items():
                if j in positions:
                    span(periods[name],b,row,prev)
                    changes[name+'_begins'] += int(rec['truth'][row[7]-1]['state']==0)
                    changes[name+'_returns'] += int(rec['truth'][row[7]-1]['state']!=0)
                    for mode,out in masks.items():
                        mask = out[j]
                        stats[name+'/'+mode].update(n=1, exact=int(mask==2),
                            excluded=int(not (mask&2)), uncertain=int(mask.bit_count()>1))
                    group = 'first'
                elif actor=='legit':
                    check(row[3]==0)
                    group = 'routine'
                else:
                    continue
                for cut,seq in (('collector',options),('client216',filtered)):
                    add_pair(overlap[name+'/'+cut],group,seq,flags[j][0]|flags[j][1],
                             {mode:values[j] for mode,values in masks.items()})
    check(changes['runs']==12 and periods['archive']['n']==6088)
    check(all(v['n']==28 for v in stats.values()) and len(stats)==4)
    check(all(v['exact']==0 for v in stats.values()))  # no inherited hit outside single-A set
    result = {}
    for key,table in overlap.items():
        pop = table.pop('population')
        check(pop['routine']['all']==4319 and pop['first']['all']==28)
        plain = table['description']
        controls = sum(plain['routine'][k] for k in plain['first'].keys() & plain['routine'].keys())
        check(controls==18)
        withheld = {}
        for mode in frozen.v.MODES:
            rows = table['description_mask_'+mode]['routine']
            selected = {k:v for k,v in rows.items() if k[:-1] in plain['first']}
            check(sum(selected.values())==controls)
            withheld[mode] = dict(n=controls,
                excluded_q0=sum(n for k,n in selected.items() if not k[-1]&1))
        result[key] = dict(population=pop, original_masks_on_shared_controls=withheld,
                           comparisons={k:limits(v,controls,'_mask_' in k) for k,v in table.items()})
    prior = result['strict/client216']['comparisons']['description']
    check(prior['groups']==[[2,4],[16,8]] and prior['first_overlap']==12)
    return dict(archive=h.old.archives.m.PUBLIC_SHA, pins={
        p.name:digest(p) for p in (Path(__file__),HERE/'prefix214.py',HERE/'horizon216.py',
            HERE/'score200.py',HERE/'score206.py',HERE/'sealed206.json',HERE/'reference_order146.py',
            HERE/'handover144.py',HERE/'score138.py',order.p.LAB/order.p.SNAPSHOT)},
        firsts=changes, sealed206_pair=stats, clocks=periods, overlap=result,
        phase_labels='scenario, retrospective only', mask_timing=None,
        quality='session_quality of A, compared to previously registered successful auth',
        clocks_note='p = previous return for the same serial actor, h = occurred_s, '
                    'u = latency_ms converted to ticks, rounded down. '
                    'Count contradictions h-u < p separately. Use neither value for prediction.',
        view='collector without client returns or client216 with retrospective client filter',
        mask='pair from sealed206, with full descriptions even if a field was hidden',
        inputs='previous A, prior authentication and flow, B request fields at HTTP registration',
        controls='legitimate actor only, not scenario actor at q0',
        limit='5% per matched routine set. Single A: preserve old outputs for missing or '
              'multiple A. Free unmatched: all of these answers may be correct. '
              'Keep exclusions: cannot assign q1 if the issued set excluded q1.',
        handler_entry=None, actual_use=None, delivery=None, corporate_incidents=None)


if __name__=='__main__':
    save('prefix218',replay(Path(sys.argv[1])),sys.argv[2:])
