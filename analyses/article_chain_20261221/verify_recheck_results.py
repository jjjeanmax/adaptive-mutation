"""Independent recount of the saved six JSONL journals, with no phase estimator imports."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial/eve_recheck_measured'
MODES = ('both', 'no_work', 'no_right', 'foreign_right')
GROUPS = ('allowed_running', 'allowed_finished', 'withdrawn')
BUDGET_NS = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent operation, time, or journal')


def key(row):
    return row['session'], row['task'], row['version']


def index(row):
    return row['index'], row['version'], row['lane']


def channel(records, calls):
    """Match original service replies to coordinator time without subtracting remote clocks."""
    seen = set()
    host = peer = 0
    for seq, (row, call) in enumerate(zip(records, calls, strict=True), 1):
        check(row['seq'] == seq and row == call['reply'] and row['nonce'] not in seen)
        check(all(row[k] == v for k, v in call['request'].items()))
        check(host <= call['sent_ns'] <= call['arrived_ns'] and peer <= row['local_ns'])
        seen.add(row['nonce'])
        host, peer = call['arrived_ns'], row['local_ns']
        if row['op'] != 'close':
            yield key(row), dict(row, start=call['sent_ns'], arrival=host)


def outcomes(data):
    service, rights = defaultdict(list), defaultdict(list)
    for k, row in channel(data['journal'], data['calls']):
        service[k].append(row)
    for k, row in channel(data['mandates'], data['grants']):
        rights[k].append(row)
    check(service.keys() == rights.keys() and len(service) == 480)
    paired = defaultdict(list)
    for k, records in service.items():
        grant, lookup, review, confirm = rights[k]
        check([r['op'] for r in rights[k]] == ['issue', 'lookup', 'review', 'confirm'])
        check([r['op'] for r in records if r['op'] != 'read'] == ['begin', 'current', 'probe', 'inspect'])
        begin, current, probe, inspect = [r for r in records if r['op'] != 'read']
        reads = [r for r in records if r['op'] == 'read']
        check([r['parts'] for r in reads] == [1, 2, 3])
        check(len({r['operation'] for r in [*records, lookup, review, confirm]}) == 1)
        check(len({r['ticket'] for r in rights[k]}) == 1)
        check({r['scope'] for r in rights[k]} == {r['resource'] for r in records} == {begin['resource']})
        check(type(review['revoked']) is bool and review['revoked'] is confirm['revoked']
              and begin['resource'] in ('directory', 'file'))
        for p, r in enumerate(reads):
            payload = (bytes(range(p*64, p*64+64)) if r['resource'] == 'file' else f'part{p}'.encode())
            check(r['sha256'] == sha256(payload).hexdigest())
        check(grant['arrival'] < begin['start'] and current['arrival'] < lookup['start']
              and lookup['arrival'] < reads[0]['start'] and reads[0]['arrival'] < probe['start']
              and probe['arrival'] < review['start'] and review['arrival'] < inspect['start']
              and inspect['arrival'] < confirm['start'])
        paired[k[0], k[2]].append(review['revoked'])
        yield k, (begin, reads, review, inspect, confirm)
    check(len(paired) == 240 and all(sorted(p) == [False, True] for p in paired.values()))


def group(finish, when, revoked):
    # The outcome boundary is the third read receipt. Neither probe nor inspect defines this label.
    return 'withdrawn' if revoked else ('allowed_finished' if finish <= when else 'allowed_running')


def classify(sources):
    work, right = sources['work'], sources['right']
    check(work in ('running', 'ended', 'missing') and right in ('accepted', 'withdrawn', 'missing', 'mismatch'))
    if right in ('accepted', 'withdrawn'):
        return 'no_work' if work == 'missing' else 'both'
    check(work != 'missing')
    return 'no_right' if right == 'missing' else 'foreign_right'


def issue(pack, k, begin, arms):
    check(pack['available_ns'] < pack['tick_ns'] <= pack['issued_ns'] <= pack['received_ns'])
    check(pack['decisions'].keys() == set(arms))
    out = {}
    for arm, row in pack['decisions'].items():
        binding = row['operation_binding']
        check((row['binding'][1], row['task_id'], binding['operation_version']) == k
              and binding['operation_id'] == begin['operation'] and row['tick_ns'] == pack['tick_ns'])
        out[arm] = row['phases'] == ['q0']
    return out


def evaluate(data):
    reference = dict(outcomes(data))
    uses = {index(r): r for r in data['use']}
    check(len(uses) == len(data['use']) == 480 and len(data['ticks']) == 960)
    seen, bound = set(), {}
    for tick in data['ticks']:
        ident, step = index(tick), tick['step']
        check(ident in uses and step in (0, 1) and (ident, step) not in seen)
        seen.add((ident, step))
        row = tick['decisions']['review']
        k = row['binding'][1], row['task_id'], tick['version']
        check(k == bound.setdefault(ident, k))
        begin, reads, review, inspect, confirm = reference[k]
        if step == 0:
            check(begin['arrival'] < tick['tick_ns'] <= tick['issued_ns'] <= tick['received_ns'] < reads[0]['start']
                  and all(d['phases'] == ['q0'] for d in tick['decisions'].values()))
            continue
        u = uses[ident]
        new = u['renewal']
        check(tick['probe_status'] == 'missing' and review['arrival'] <= tick['available_ns']
              and tick['received_ns'] < inspect['start'] and confirm['arrival'] <= u['checked_ns']
              <= u['received_ns'] <= new['available_ns'])
        check(u['result']['automatic_defender_action_authorized'] is False)
        q2 = issue(tick, k, begin, ('review', 'strict', 'probe'))
        q3 = issue(new, k, begin, ('strict', 'probe'))
        q3['filter'] = u['result']['phases'] == ['q0']
        finished, revoked = reads[-1]['arrival'], review['revoked']
        # The same reference applies throughout each decision, including delivery.
        for pack in (tick, new):
            check(finished < pack['tick_ns'] or reads[-1]['start'] > pack['received_ns'])
        second = group(finished, tick['issued_ns'], revoked)
        third = group(finished, new['issued_ns'], revoked)
        check(third == group(finished, u['checked_ns'], revoked))
        mode = classify(new['sources'])
        yield mode, second, third, q2, q3, {
            'start_to_issue': new['issued_ns'] - begin['start'],
            'start_to_receipt': new['received_ns'] - begin['start'],
            'additional_to_receipt': new['received_ns'] - tick['received_ns'],
        }
    check(set(bound.values()) == reference.keys())


def latency(values):
    ordered = sorted(values)
    return dict(minimum=ordered[0], median=median(ordered), p95_nearest_rank=ordered[(95*len(ordered)-1)//100],
                maximum=ordered[-1])


def outcome(group_id, q0):
    if group_id == 'allowed_running':
        return 'correct_q0' if q0 else 'missed'
    return 'wrong_q0' if q0 else 'no_q0_required'


def report(rows):
    c = Counter()
    changes = defaultdict(Counter)
    times = defaultdict(list)
    for _, second, third, q2, q3, delays in rows:
        for moment, state, decisions in (('second', second, q2), ('third', third, q3)):
            c[moment, state] += 1
            for arm, flag in decisions.items():
                c[moment, arm, state] += int(flag)
        # Reusing a prior result is a retrospective comparator, not another live output.
        c['carry_review', third] += int(q2['review'])
        c['finished_between_allowed'] += int(second == 'allowed_running' and third == 'allowed_finished')
        for previous, following in [('review', 'probe'), ('strict', 'strict'), ('probe', 'probe')]:
            before = outcome(second, q2[previous])
            after = outcome(third, q3[following])
            changes[previous + '_to_' + following][before + '_to_' + after] += 1
        for label, delay in delays.items():
            times[label].append(delay)
    return dict(operations=len(rows), previously_running_now_finished=c['finished_between_allowed'],
                groups={t: [c[t, g] for g in GROUPS] for t in ('second', 'third')},
                q0={t: {a: [c[t, a, g] for g in GROUPS] for a in arms}
                    for t, arms in [('second', ('review', 'strict', 'probe')), ('third', ('filter', 'strict', 'probe'))]},
                carry_second_review_to_third=[c['carry_review', g] for g in GROUPS],
                transitions=dict(changes), delays_ns={k: latency(v) for k, v in times.items()},
                received_within_budget=sum(d < BUDGET_NS for d in times['start_to_receipt']))


def recount():
    raw = {name: (ROOT / (name + '.jsonl')).read_bytes()
           for name in ('calls', 'journal', 'grants', 'mandates', 'ticks', 'use')}
    data = {name: [json.loads(r) for r in wire.splitlines()] for name, wire in raw.items()}
    rows = list(evaluate(data))
    check(Counter(r[0] for r in rows) == dict.fromkeys(MODES, 120))
    return dict(pins={k: sha256(v).hexdigest() for k, v in raw.items()}, group_order=list(GROUPS),
                reference='third read receipt and original review on the coordinator clock',
                mode_from='recorded work and right channel statuses', budget_ns=BUDGET_NS,
                carry='retrospective transfer of second review without updating state',
                missed='no singleton q0 while allowed and running',
                wrong_q0='singleton q0 after completion or withdrawal',
                overall=report(rows), by_delivery={m: report([r for r in rows if r[0] == m]) for m in MODES},
                incident_phase_accuracy=None)


if __name__ == '__main__':
    result = recount()
    if sys.argv[1:] == ['--verify']:
        check(result == json.loads((HERE / 'recheck_results.json').read_bytes()))
        print('recheck groups, delays and transitions reproduced')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
