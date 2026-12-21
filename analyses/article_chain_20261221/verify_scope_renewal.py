"""Second recount using only peer events and coordinator records. No estimator imports."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial'
PHASES = ['q'+str(i) for i in range(6)]


def check(ok):
    if not ok:
        raise ValueError('inconsistent operation or receiver chronology')


def interval(rows):
    return {'pairs': len(rows), 'median_lower_ns': median(x for x,y in rows),
            'median_upper_ns': median(y for x,y in rows),
            'maximum_upper_ns': max(y for x,y in rows)}


def recommendations(views, initial_ids):
    """At the second tick only, with no ledger, schedule or outcome argument."""
    earlier = views['reviewed']
    ordinary = earlier['phases'] == ['q0']
    current_ids = set(earlier['mandate_evidence_ids'])
    reviewed = initial_ids < current_ids and len(current_ids) == 3
    return {'unconditional': True,
            'until_revoked': earlier['mandate_status'] != 'revoked_mandate',
            'reviewed_q0': ordinary,
            'reviewed_q0_with_reply': ordinary and reviewed,
            'strict_q0': views['strict']['phases'] == ['q0'],
            'hold_all': False}


def analyze(name):
    folder = LAB / ('eve_'+name+'_measured')
    pins = json.loads((folder/'summary.json').read_bytes())['pins']

    def read(label):
        raw = (folder/(label+'.jsonl')).read_bytes()
        check(sha256(raw).hexdigest() == pins[label])
        return [json.loads(line) for line in raw.splitlines()]

    grants, journal = read('grants'), read('mandates')
    service, calls = read('journal'), read('calls')
    check([g['reply'] for g in grants] == journal and [s['reply'] for s in calls] == service)
    reviews = {}
    starts = {}
    receipts = defaultdict(list)
    for record in grants:
        body = record['reply']
        if body['op'] == 'review':
            key = body['session'], body['version']
            check(record['sent_ns'] <= record['arrived_ns'])
            starts.setdefault(key, (record['sent_ns'], record['arrived_ns']))
            token = body['operation']
            check(token not in reviews)
            reviews[token] = body
    for call in calls:
        row = call['reply']
        if row['op'] == 'read':
            receipts[row['operation']].append(call)
    check(len(starts) == 80 and len(reviews) == 160 and receipts.keys() == reviews.keys())
    ticks = read('ticks')
    counts, samples, crossing = defaultdict(Counter), defaultdict(list), defaultdict(list)
    used = set()
    initial = {}
    policies = defaultdict(Counter)
    for tick in ticks:
        step = tick['step']
        views = tick['decisions']
        first = views['reviewed']
        op = first['operation_binding']['operation_id']
        original = reviews[op]
        pair = original['session'], original['version']
        left, right = starts[pair]
        check(type(step) is int and 0 <= step <= 2 and (op,step) not in used and len(receipts[op]) == 3)
        check(all((r['reply']['session'],r['reply']['task'],r['reply']['version']) ==
                  (original['session'],original['task'],original['version']) for r in receipts[op]))
        used.add((op,step))
        at = tick['received_ns']
        check(tick['tick_ns'] <= tick['issued_ns'] <= at < receipts[op][step]['sent_ns'])
        if step == 0:
            check(at < left)
            ids = set(first['mandate_evidence_ids'])
            check(len(ids) == 2 and first['phases'] == ['q0'])
            initial[op] = tick['tick_ns'], ids
            continue
        check(receipts[op][0]['arrived_ns'] <= left <= right < tick['tick_ns']
              and receipts[op][step-1]['arrived_ns'] <= tick['tick_ns'])
        denied = original['revoked']
        group = 'withdrawn' if denied else 'retained'
        if denied:
            samples[step].append((at-right,at-left))
        if name == 'renewal' and step == 1:
            fresh_work = receipts[op][0]['reply']['nonce'] in first['work_evidence_ids']
            fresh_review = original['nonce'] in first['mandate_evidence_ids']
            mode = ('both' if fresh_work else 'review') if fresh_review else ('queue' if fresh_work else 'neither')
            check(fresh_review == (tick['available_ns'] is not None))
            check(first['work_evidence_ids'] == views['strict']['work_evidence_ids']
                  and first['mandate_evidence_ids'] == views['strict']['mandate_evidence_ids'])
            crossing[pair].append((mode, denied))
            earlier_tick, initial_ids = initial[op]
            for policy, issue in recommendations(views, initial_ids).items():
                outcome = policies[policy]
                outcome[group] += 1
                outcome['continued_after_withdrawal'] += int(denied and issue)
                outcome['held_despite_permission'] += int(not denied and not issue)
                outcome['continued_with_old_snapshot'] += int(issue and first['snapshot_ns'] < earlier_tick)
        for arm, output in views.items():
            check(output['binding'][1] == original['session'] and output['task_id'] == original['task']
                  and output['operation_binding']['operation_id'] == op
                  and output['operation_binding']['operation_version'] == original['version']
                  and output['phases'] in (['q0'], PHASES))
            routine = output['phases'] == ['q0']
            flag = output['mandate_status'] == 'revoked_mandate'
            check(not (routine and flag))
            if routine:
                check(at < output['valid_until_ns'])
            k = str(step)+'_'+arm+'_'+group
            counts[k]['n'] += 1
            counts[k]['q0'] += int(routine)
            counts[k]['flag'] += int(flag)
            counts[k]['no_status'] += int(not routine and not flag)
            if denied and flag:
                samples[str(step)+'_'+arm+'_flag'].append((at-right,at-left))
    check(len(used) == 480 and len(counts) == 8 and all(r['n'] == 80 for r in counts.values()))
    modes = Counter()
    for pair, rows in crossing.items():
        check(len(rows) == 2 and rows[0][0] == rows[1][0] and rows[0][1] != rows[1][1])
        modes[rows[0][0]] += 1
    if name == 'renewal':
        check(modes == dict(both=20,queue=20,review=20,neither=20))
        check(len(policies) == 6 and all(c['withdrawn'] == c['retained'] == 80 for c in policies.values()))
    return {'counts': dict(counts), 'response_after_change': {str(k): interval(x) for k,x in samples.items()},
            'offline_recommendations_step_1': dict(policies),
            'observed_paired_channels_at_step_1': dict(modes)}


if __name__ == '__main__':
    outcome = {name:analyze(name) for name in ('revocation','renewal')}
    if sys.argv[1:] == ['--verify']:
        check(outcome == json.loads((HERE/'scope_renewal.json').read_bytes()))
        print('raw decision and change intervals match')
    else:
        print(json.dumps(outcome, sort_keys=True, indent=2))
