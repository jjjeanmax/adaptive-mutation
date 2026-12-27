"""Audit only, on sealed 233C and 232E predictions. No optimizer or new policy."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import score233c as current
import score232e as previous
import score221
import reference_order146 as reference
from capture221 import HERE, check, verify_or_write

a = previous.a
DEST = HERE/'cause234.json'
MODES = ('clean', 'both_bursts')


def trace(run, i, mode, frozen):
    """Explain, but never replace, the recorded masks. No phase/role input."""
    cap = current.cap
    model = cap.TaskModel(json.loads(cap.f.MODEL.read_bytes()))
    observer = cap.PortableHistory(model)
    result = []
    for at, calls, receipts, closed, _ in cap.z.inputs(run, i, mode, set()):
        for work in observer.issue(at, calls, receipts):
            call = work.call
            pair = observer.entries.consume(call.token, call)
            check(frozen[len(result)][:2] == pair)
            before, scale = None, None
            if work.claimed >= 0 and work.confirmed == work.claimed:
                context = work.context[work.claimed]
                if context is not None:
                    past, series, _ = context
                    before = model.infer(past, call.method, call.service, call.kind)[0]
                    if series is not None:
                        scale = series[4]
            result.append((pair[0], before, scale))
        observer.close(closed)
    check(len(result) == len(frozen))
    return result


def summarize(masks):
    return dict(n=len(masks), correct=masks.count(2),
                excluded=sum(not (m & 2) for m in masks),
                wrong_single=sum(m != 2 and m.bit_count() == 1 for m in masks))


def local(root):
    data = current.load()
    reference.provenance(root)
    out = {}
    for i, run in enumerate(current.f.m.source(root)):
        for mode in MODES:
            forecast = current.cap.decode(data.pop(f'{i}/{mode}'))
            evidence = trace(run, i, mode, forecast)
            # Only the later audit has access to the reference roles or labels.
            refs = current.t.prior.reference(run)
            tags = reference.ordering(run)
            groups = defaultdict(list)
            for (mask, base, scale), row, tag in zip(evidence, refs, tags, strict=True):
                if row[3] != 1:
                    continue
                check(row[7] > 0)
                prev = run['truth'][row[7]-1]['state']
                bucket = 'at_boundary' if tag != 'apart' else f'after_q{prev}'
                groups[bucket].append(mask)
                if tag == 'apart' and base == 2 and mask == 7:
                    check(scale is not None)
                    groups[f'expanded_q1_scale_ns_{scale}'].append(mask)
            out[f'{i}/{mode}'] = {k:summarize(v) for k,v in groups.items()}
    check(not data)
    return out


def available(change, at, delay=0):
    return change is not None and max(change['completed_s'],change['received_s']+delay) < at


def historical(rec, refs, events, hidden, audit):
    """Retrospective grouping. A prior 409 belongs to a verified older event.

    Its outcome must have been registered strictly before the transition.
    No attribution of the current event is used to classify the prior signal.
    """
    truth = rec['truth']
    stamps = [item['time_s'] for item in truth]
    check(len(rec['mutations']) <= 1)
    change = next(iter(rec['mutations']), None)
    slots = [bisect_right(stamps, e['received_s']) - 1 for e in events]
    prior = {}
    for j,(row,e) in enumerate(zip(refs,events,strict=True)):
        check(row[2] == truth[slots[j]]['state'])
        if e['status'] != 409:
            continue
        audit['status409'] += 1
        audit['visible409'] += int(not hidden[j])
        audit['old_service409'] += int(change is not None and e['target']==change['from'])
        audit['routine409'] += int(row[0]==0)
        audit['ambiguous409'] += int(row[0] is None)
    # Label-side check only. A matching client's return does not imply
    # the receiver actually used this evidence at service registration.
    clients = [x for x in rec['clients'] if x['actor']==a.REF.ACTORS[1]]
    for slot,(old,now) in enumerate(zip(truth,truth[1:]),1):
        t = now['time_s']
        if not (old['state'] and now['state']==1 and t<rec['observation_end_s']):
            continue
        audit['returns'] += 1
        audit[f'from_q{old["state"]}'] += 1
        notice = available(change,t)
        audit['notice_before'] += int(notice)
        receipt = next((x for x in reversed(clients) if x['time_s']<t),None)
        agent = [j for j,(e,r) in enumerate(zip(events,refs,strict=True))
                 if e['received_s']<t and r[0]!=0]
        j = agent[-1] if agent else None
        trusted = (j is not None and refs[j][0]==1 and events[j]['status']==409
                   and change is not None and events[j]['target']==change['from']
                   and receipt is not None and receipt['status']==409
                   and events[j]['received_s']<receipt['time_s']<t)
        audit['prior_old409'] += int(trusted)
        visible = trusted and not hidden[j]
        audit['prior_visible409'] += int(visible)
        prior[slot] = (old['state'],notice,visible)
    labels = {}
    for j,slot in enumerate(slots):
        if refs[j][2] != 1:
            continue
        if slot not in prior:
            check(slot>0 and truth[slot-1]['state']==0)
            labels[j] = ('after_q0',)
        else:
            q,notice,visible = prior[slot]
            check(stamps[slot] <= events[j]['occurred_s'])
            # 250 ms extra delay on the notice only. For this sensitivity
            # comparison we require receipt even before request occurrence.
            delayed = available(change,events[j]['occurred_s'],.250)
            labels[j] = ('returned',f'after_q{q}',f'notice{int(notice)}_server409_{int(visible)}',
                         f'delayed_notice_{int(delayed)}',
                         f'after_q{q}_server409_{int(visible)}')
    return labels


def choices(counts, rows, slots, indexes, variants):
    """Project complete feasible blocks. Min/max for each count separately."""
    keys = {k for j in indexes for k in slots.get(j,())}
    for key in keys:
        for column,name in ((0,'ordinary'),(2,'retrospective')):
            scenarios = []
            for lanes in variants:
                masks = [rows[j][column] for j,lane in zip(indexes,lanes,strict=True)
                         if lane==1 and key in slots.get(j,())]
                check(all(masks))
                scenarios.append(summarize(masks))
            dst = counts[key][name]
            for field in scenarios[0]:
                values = [scenario[field] for scenario in scenarios]
                dst['min_'+field] += min(values)
                dst['max_'+field] += max(values)


def transfer(folder):
    h = previous.h
    data = json.loads(h.SEAL.read_bytes())
    check(verify_or_write(h.SEAL,data,False)==previous.LOCK and data['pins']==h.pins())
    out = {}
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(score221.reference(rec))
            events = [e for _,_,e in a.ARCH.p.events(rec) if e['target']!='peer']
            unique,coupled = previous.split(rec,refs)
            for mode in MODES:
                totals = out.setdefault(f'{part}/{mode}',dict(
                    audit=Counter(),groups=defaultdict(lambda:defaultdict(Counter))))
                audit,counts = totals['audit'],totals['groups']
                rows = h.decode(data['records'].pop(f'{part}/{i}/{mode}'))
                check(len(refs)==len(rows))
                hidden = list(a.ARCH.m.losses(len(rows),mode.removeprefix('both_'),i))
                labels = historical(rec, refs, events, hidden, audit)
                audit.update(runs=1,n=len(refs),ambiguous=len(refs)-len(unique))
                relevant = [j for j,lane in unique if j in labels and lane==1]
                for j in relevant:
                    for key in labels[j]:
                        counts[key]['known'].update(n=1,ordinary_excluded=int(not rows[j][0]&2),
                            retrospective_excluded=int(not rows[j][2]&2))
                choices(counts,rows,labels,relevant,[(1,)*len(relevant)])
                for indexes,variants in coupled:
                    for j in indexes:
                        for key in labels.get(j,()):
                            counts[key]['known']['ambiguous_candidates'] += 1
                    choices(counts,rows,labels,indexes,variants)
    return out


def audit(root,folder):
    return dict(plan=a.c.digest(HERE/'PLAN234.md'),script=a.c.digest(Path(__file__)),
                local_predictions=current.LOCK,transfer_predictions=previous.LOCK,
                local=local(root),transfer=transfer(folder),timely=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or (len(sys.argv)==4 and sys.argv[3]=='--write'))
    print(verify_or_write(DEST,audit(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
