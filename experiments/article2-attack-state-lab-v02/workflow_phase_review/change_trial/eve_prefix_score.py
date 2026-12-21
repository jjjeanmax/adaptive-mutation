"""Verify the frozen prefix, two guest journals and the controller before scoring."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from . import eve_prefix as e, eve_purpose_score as s
from .eve_prefix_journals import audit
from .run import digest, encode, require
from ..evaluate import natural


def validate(rows, frozen, *, design=e):
    jobs = list(design.schedule())
    require(len(rows) == len(frozen) == len(jobs)*2, 'missing measurements')
    clock = rows[0]['clock']
    previous = -1
    for i, (block, _, case, resource, policy) in enumerate(jobs):
        group = rows[2*i:2*i+2]
        start, admitted, closing, closed = (group[0][f] for f in ('start_ns', 'admitted_ns','closing_ns','closed_ns'))
        require(start > previous, 'overlapping sessions')
        chain = [start, admitted]
        for lane, r in enumerate(group):
            prefix = {k:v for k,v in r.items() if k not in ('closing_ns','closed_ns','attempts','undelivered')}
            prefix['parts'] = r['parts'][:1]
            require(encode(prefix) == encode(frozen[2*i+lane]), 'edited prefix')
            require(r['plan'] == design.PLAN and r['clock'] == clock and r['block'] == block and r['pair'] == i
                    and r['lane'] == lane and r['request']['resource'] == resource and r['condition'] == case
                    and r['policy'] == policy and r['start_ns'] == start and r['admitted_ns'] == admitted
                    and r['closing_ns'] == closing and r['closed_ns'] == closed, 'unexpected schedule')
            event = r['parts'][0]
            chain.extend(event[k] for k in ('started_ns','read_ns','sent_ns','arrived_ns'))
            require(event['status'] == 'sent' and len(r['attempts']) == min(2, len(r['parts']))
                    and ('undelivered' in r) == (r['attempts'][-1]['status'] == 'expired_after_read'),
                    'incomplete attempt sequence')
        for r in group:
            chain.extend([r['asked_ns'], r['available_ns']])
        for lane, r in enumerate(group):
            tick = r['tick_ns']
            require(tick >= start + 100*e.p.MS and tick > group[-1]['available_ns'], 'premature tick')
            chain.extend([tick, r['issued_ns'], r['received_ns']])
            require(encode(design.decide(group, lane, tick)) == encode(r['decision']), 'prediction did not reproduce')
        for j in (0, 1):
            for r in group:
                if len(r['attempts']) <= j:
                    continue
                a = r['attempts'][j]
                at = a['at_ns']
                require(at > group[-1]['received_ns'], 'early attempt')
                chain.append(at)
                if not e.authorized(r, at):
                    require(a['status'] == 'held' and len(r['parts']) == j+1, 'unapproved access')
                    continue
                event = r['parts'][j+1] if len(r['parts']) > j+1 else r.get('undelivered')
                require(event and at == event['started_ns'] and event['status'] == a['status'], 'missing read')
                chain.extend([event['read_ns'], event['sent_ns']])
                if e.authorized(r, event['sent_ns']):
                    require(a['status'] == 'sent' and len(r['parts']) > j+1, 'missing sending record')
                    chain.append(event['arrived_ns'])
                else:
                    require(a['status'] == 'expired_after_read' and 'sink' not in event, 'expired release')
        chain.extend([closing, closed])
        require(all(natural(t) for t in chain) and chain == sorted(chain), 'invalid causal chronology')
        previous = closed


def durations(values):
    return dict(minimum=min(values), median=median(values), maximum=max(values))


def collisions(controls, truth):
    """Empirical upper limit for the named projections, using only the control arm."""
    partitions = {key: defaultdict(Counter) for key in ('declared', 'own', 'own_and_neighbor')}

    def values(row):
        return tuple(row['decision']['methods'][m]['use'] for m in ('declaration', 'prefix'))

    for i, row in enumerate(controls):
        other = controls[i ^ 1]
        require(other['request']['session'] == row['request']['session'], 'unpaired controls')
        stored = truth[row['request']['operation']]['stored']
        own = (row['request']['resource'], *values(row))
        partitions['declared'][own[:2]][stored] += 1
        partitions['own'][own][stored] += 1
        # Both raw probes were available before either tick. This is post hoc, no policy involved.
        partitions['own_and_neighbor'][own + values(other)][stored] += 1
    return {key: dict(groups=len(cells), max_correct=sum(max(c.values()) for c in cells.values()),
                      mixed_rows=sum(sum(c.values()) for c in cells.values() if len(c) == 2),
                      values=[dict(features=list(k), saved=v[True], counted=v[False]) for k,v in cells.items()])
            for key, cells in partitions.items()}


def score(folder, *, design=e):
    rows = s.read(folder/'raw.jsonl')
    validate(rows, s.read(folder/'frozen.jsonl'), design=design)
    truth = audit(folder, rows, sizes=[(2, job[1]) for job in design.schedule()])
    controls = [r for r in rows if r['policy'] == 'control']
    require(all(len(r['parts']) == 3 for r in controls), 'missing control outcome')

    def measurements(subset):
        control = [r for r in subset if r['policy'] == 'control']
        models = {m: s.compare(control, truth, m, actual=True) for m in e.METHODS}
        effects = {}
        for policy in e.POLICIES:
            arm = [r for r in subset if r['policy'] == policy]
            out = s.effects(arm, truth)
            # All first fragments were actually read. Distinguish the two subsequent attempts.
            out['held_before_continuation'] = out.pop('held_before_read')
            out['public_prefix_buffered'] = sum(r['probe']['buffer_sha256'] is not None for r in arm)
            out['only_prefix'] = sum(len(r['parts']) == 1 for r in arm)
            out['retained_bytes'] = sum(x['bytes'] for r in arm
                                        if (x := truth[r['request']['operation']])['stored'])
            effects[policy] = out
        return dict(control_forecasts=models, policies=effects)

    files = sorted(folder.glob('*.jsonl'))
    require(len(files) == 8, 'expected eight logs')
    return dict(plan=design.PLAN, sha256={f.name:digest(f.read_bytes()) for f in files},
                tasks=len(rows), sessions=len(rows)//2, actual_full_control=len(controls),
                local_receipt_ns=durations([r['received_ns']-r['start_ns'] for r in rows]),
                compute_ns=durations([r['issued_ns']-r['tick_ns'] for r in rows]),
                late=sum(s.late(r) for r in rows), delivered_parts=sum(len(r['parts']) for r in rows),
                stored_files=sum(item['stored'] for item in truth.values()),
                all=measurements(rows), exploratory_limits=collisions(controls, truth),
                stable=measurements([r for r in rows if not r['condition'].startswith('switch')]),
                switched=measurements([r for r in rows if r['condition'].startswith('switch')]),
                by_case={c:measurements([r for r in rows if r['condition']==c]) for c in design.CASES},
                independently_labelled_attack_phases=0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = score(args.folder)
    output = args.folder / 'summary.json'
    if args.verify:
        require(encode(result) == output.read_bytes(), 'archived summary mismatch')
    else:
        with output.open('xb') as f:
            f.write(encode(result))
    print(result['tasks'], result['delivered_parts'], result['late'])
