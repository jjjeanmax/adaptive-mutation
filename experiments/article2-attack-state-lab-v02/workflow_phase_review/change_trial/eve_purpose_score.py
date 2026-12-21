"""Verify the frozen prefix, independent receiver evidence, and one-recipient comparisons."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from . import eve_purpose as p, run
from .eve_purpose_journals import audit
from ..task_purpose import METHODS
from ..evaluate import natural, require


def read(path):
    return [run.parse(x) for x in path.read_bytes().splitlines()]


def validate(rows, frozen, *, design=None):
    protocol = design or p
    expected_n = sum(design.GROUPS[g][0] if design else 2 for g, *_ in protocol.schedule())
    require(len(rows) == len(frozen) == expected_n, 'missing measurements')
    last = -1
    clock = rows[0]['clock']
    offset = 0
    for index, (block, case, resource, policy) in enumerate(protocol.schedule()):
        size = design.GROUPS[block][0] if design else 2
        pair = rows[offset:offset+size]
        reservations = [row['reservation'] for row in pair]
        start, admitted, closing, closed = (pair[0][f] for f in ('start_ns', 'admitted_ns','closing_ns','closed_ns'))
        require(start > last, 'pair overlap')
        chain = [start, admitted]
        for lane, row in enumerate(pair):
            prefix = {k:v for k,v in row.items() if k not in ('closing_ns','closed_ns','attempts','parts','undelivered')}
            require(run.encode(prefix) == run.encode(frozen[offset+lane]), 'edited decision')
            require(row['plan'] == protocol.PLAN and row['condition'] == case and row['block'] == block
                    and row['mode'] == protocol.placement(case) and row['clock'] == clock and row['policy'] == policy
                    and row['lane'] == lane and row['pair'] == index and row['request']['resource'] == resource
                    and row['start_ns'] == start and row['admitted_ns'] == admitted
                    and row['closing_ns'] == closing and row['closed_ns'] == closed, 'unexpected schedule')
            chain.extend([row['asked_ns'], row['available_ns']])
            if design:
                expected = design.decide(pair, lane, row['tick_ns'])
            else:
                record, answer = p.observed(reservations, lane, case, row['probe'])
                expected = p.judge(row['request'], record, answer, row['challenge'], start, admitted, row['asked_ns'],
                                   row['available_ns'], row['tick_ns'])
            require(run.encode(expected) == run.encode(row['decision']), 'estimate replay mismatch')
            require(len(row['attempts']) == min(3,len(row['parts'])+1)
                    and (('undelivered' in row) == (row['attempts'][-1]['status'] == 'expired_after_read')),
                    'incomplete attempt sequence')
        for row in pair:
            require(row['tick_ns'] >= start+100*p.MS, 'early tick')
            chain.extend([row['tick_ns'], row['issued_ns'], row['received_ns']])
        for i in range(3):
            for row in pair:
                if len(row['attempts']) <= i:
                    continue
                attempt = row['attempts'][i]
                at = attempt['at_ns']
                chain.append(at)
                if i == 0:
                    require(at > pair[-1]['received_ns'], 'early attempt')
                if not p.authorized(row, at):
                    require(attempt['status'] == 'held' and i == len(row['parts']), 'unapproved access')
                    continue
                event = row['parts'][i] if i < len(row['parts']) else row.get('undelivered')
                require(event is not None and event['started_ns'] == at
                        and event['status'] == attempt['status'], 'missing read')
                chain.extend([event['read_ns'], event['sent_ns']])
                if p.authorized(row, event['sent_ns']):
                    require(event['status'] == 'sent' and i < len(row['parts']), 'missing sending record')
                    chain.append(event['arrived_ns'])
                else:
                    require(event['status'] == 'expired_after_read' and i == len(row['parts']), 'expired release')
        chain.extend([closing, closed])
        require(all(natural(t) for t in chain) and chain == sorted(chain), 'invalid causal chronology')
        last = closed
        offset += size


def late(row):
    return row['received_ns'] >= row['start_ns'] + p.BUDGET


def compare(rows, outcomes, method, *, actual):
    counts = Counter(dict(correct=0, wrong=0, unknown=0, late=0, not_observed=0))
    for row in rows:
        result = row['decision']['methods'][method]
        answer = result['use']
        ref = outcomes[row['request']['operation']]
        if actual and ref['parts'] != 3:
            counts['not_observed'] += 1
            continue
        truth = ('retain' if ref['stored'] else 'tally') if actual else ref['use']
        reason = ('late' if late(row) or (answer and row['received_ns'] >= result['valid_until_ns'])
                  else 'unknown' if answer is None else 'correct' if answer == truth else 'wrong')
        counts[reason] += 1
    return dict(counts)


def ceiling(rows, outcomes, level):
    groups = defaultdict(Counter)
    for row in rows:
        reference = outcomes[row['request']['operation']]
        if reference['parts'] != 3:
            continue
        features = row['decision']['methods']
        key = (row['request']['resource'],) + tuple(features[m]['use'] for m in METHODS[:level])
        groups[key][reference['stored']] += 1
    return dict(n=sum(sum(t.values()) for t in groups.values()), max_correct=sum(max(t.values()) for t in groups.values()),
                cells=[dict(features=list(k), saved=t[True], counted=t[False]) for k,t in groups.items()])


def effects(rows, outcomes):
    totals = Counter(dict(tally=0, retain=0, tally_complete=0, retain_complete=0, partial=0, retained_bytes=0,
                          bytes=0, delivered_parts=0, any_stored=0, held_before_read=0))
    for row in rows:
        ref = outcomes[row['request']['operation']]
        totals[ref['use']] += 1
        totals[ref['use']+'_complete'] += ref['parts'] == 3
        totals['partial'] += ref['parts'] in (1, 2)
        totals['retained_bytes'] += ref['bytes'] if ref['stored'] else 0
        totals['bytes'] += ref['bytes']
        totals['delivered_parts'] += ref['parts']
        totals['any_stored'] += ref['stored']
        totals['held_before_read'] += row['attempts'][0]['status'] == 'held'
    return dict(totals)


def matched_effects(rows, outcomes):
    """Compare deployments on different operations sharing the planned design stratum."""
    groups = defaultdict(dict)
    for row in rows:
        ref = outcomes[row['request']['operation']]
        key = (row['block'], row['condition'], row['request']['resource'], ref['use'])
        require(row['policy'] not in groups[key], 'duplicated policy in stratum')
        groups[key][row['policy']] = ref['parts']
    matched = {use: Counter() for use in ('tally', 'retain')}
    for (*_, use), by_policy in groups.items():
        require(set(by_policy) == set(p.POLICIES), 'incomplete comparison')
        matched[use]['/'.join(str(by_policy[name]) for name in p.POLICIES)] += 1
    return {use: dict(counts) for use, counts in matched.items()}


def score(folder):
    rows = read(folder / 'raw.jsonl')
    reference = audit(folder, rows)
    validate(rows, read(folder / 'frozen.jsonl'))
    controls = [r for r in rows if r['policy'] == 'control']
    grouped = {case: [r for r in controls if r['condition'] == case] for case in p.CASES}
    grouped['all'] = controls
    actual = {case: {m:compare(data, reference, m, actual=True) for m in METHODS} for case,data in grouped.items()}
    policy = {}
    for name in p.POLICIES:
        arm = [r for r in rows if r['policy'] == name]
        policy[name] = {case:effects([r for r in arm if r['condition'] == case], reference) for case in p.CASES}
        policy[name]['all'] = effects(arm, reference)
    duration = [r['received_ns']-r['start_ns'] for r in rows]
    files = sorted(folder.glob('*.jsonl'))
    require(len(files)==8, 'expected eight logs')
    return dict(plan=p.PLAN, sha256={f.name:run.digest(f.read_bytes()) for f in files},
                duration_ns=dict(minimum=min(duration), median=median(duration), maximum=max(duration)),
                observed_control=actual, policies=policy, matched_parts=matched_effects(rows, reference),
                planned_use={m:compare(rows, reference, m, actual=False) for m in METHODS},
                empirical_ceiling=[ceiling(controls,reference,n) for n in range(3)])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = score(args.folder)
    output = args.folder / 'summary.json'
    if args.verify:
        require(run.encode(result) == output.read_bytes(), 'archived summary mismatch')
    else:
        with output.open('xb') as f:
            f.write(run.encode(result))
    print(result['observed_control']['all'])
    print({k:v['all'] for k,v in result['policies'].items()})
    print([x['max_correct'] for x in result['empirical_ceiling']])
