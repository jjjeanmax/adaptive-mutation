"""Independent recount of the saved six JSONL journals, with no phase estimator imports."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial/eve_probe_measured'
ARMS = ('review', 'strict', 'probe')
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
        grant, lookup, review = rights[k]
        check([r['op'] for r in rights[k]] == ['issue', 'lookup', 'review'])
        check([r['op'] for r in records if r['op'] != 'read'] == ['begin', 'current', 'probe', 'inspect'])
        begin, current, probe, inspect = [r for r in records if r['op'] != 'read']
        reads = [r for r in records if r['op'] == 'read']
        check([r['parts'] for r in reads] == [1, 2, 3])
        check(len({r['operation'] for r in [*records, lookup, review]}) == 1)
        check(len({r['ticket'] for r in rights[k]}) == 1)
        check({r['scope'] for r in rights[k]} == {r['resource'] for r in records} == {begin['resource']})
        check(type(review['revoked']) is bool and begin['resource'] in ('directory', 'file'))
        for p, r in enumerate(reads):
            payload = (bytes(range(p*64, p*64+64)) if r['resource'] == 'file' else f'part{p}'.encode())
            check(r['sha256'] == sha256(payload).hexdigest())
        check(grant['arrival'] < begin['start'] and current['arrival'] < lookup['start']
              and lookup['arrival'] < reads[0]['start'] and reads[0]['arrival'] < probe['start']
              and probe['arrival'] < review['start'] and review['arrival'] < inspect['start'])
        paired[k[0], k[2]].append(review['revoked'])
        yield k, (begin, reads, review, inspect, {r['nonce'] for r in rights[k]})
    check(len(paired) == 240 and all(sorted(p) == [False, True] for p in paired.values()))


def group(finish, when, revoked):
    # The outcome boundary is the third read receipt. Neither probe nor inspect defines this label.
    return 'withdrawn' if revoked else ('allowed_finished' if finish <= when else 'allowed_running')


def recount():
    raw = {name: (ROOT / (name + '.jsonl')).read_bytes()
           for name in ('calls', 'journal', 'grants', 'mandates', 'ticks', 'use')}
    data = {name: [json.loads(r) for r in wire.splitlines()] for name, wire in raw.items()}
    reference = dict(outcomes(data))
    uses = {index(r): r for r in data['use']}
    check(len(uses) == len(data['use']) == 480 and len(data['ticks']) == 960)
    seen, bound = set(), {}
    results = {name: Counter() for name in ('all', 'timely')}
    for tick in data['ticks']:
        ident, step = index(tick), tick['step']
        check(ident in uses and step in (0, 1) and (ident, step) not in seen)
        seen.add((ident, step))
        row = tick['decisions']['review']
        k = row['binding'][1], row['task_id'], tick['version']
        check(k == bound.setdefault(ident, k))
        begin, reads, review, inspect, proof = reference[k]
        issued = tick['issued_ns']
        check(begin['arrival'] < tick['tick_ns'] <= issued <= tick['received_ns'])
        for arm in ARMS:
            d = tick['decisions'][arm]
            link = d['operation_binding']
            check((d['binding'][1], d['task_id'], link['operation_version']) == k
                  and link['operation_id'] == begin['operation'] and d['tick_ns'] == tick['tick_ns'])
        if step == 0:
            check(tick['received_ns'] < reads[0]['start'] and
                  all(d['phases'] == ['q0'] and not d.get('withdrawal_notice') for d in tick['decisions'].values()))
            continue
        u = uses[ident]
        used, received = u['checked_ns'], u['received_ns']
        check(review['arrival'] <= tick['available_ns'] < tick['tick_ns'] and
              tick['received_ns'] < inspect['start'] <= inspect['arrival'] < used <= received)
        finished, revoked = reads[-1]['arrival'], review['revoked']
        check(not any(r['start'] <= t < r['arrival'] for r in reads for t in (issued, used)))
        at_issue, at_use = [group(finished, t, revoked) for t in (issued, used)]
        deadline = begin['start'] + BUDGET_NS
        check(u['result']['automatic_defender_action_authorized'] is False)
        timely = tick['probe_status'] in ('running', 'ended')
        for label in ('all', 'timely') if timely else ('all',):
            c = results[label]
            c['operations'] += 1
            c['on_time_issue'] += int(tick['received_ns'] < deadline)
            c['on_time_use'] += int(received < deadline)
            c['issue', at_issue] += 1
            c['use', at_use] += 1
            for arm, d in tick['decisions'].items():
                q0 = d['phases'] == ['q0']
                transferred = q0 and tick['received_ns'] < deadline and used < min(deadline, d['valid_until_ns'])
                # Only probe has a saved downstream decision.
                if arm == 'probe':
                    actual = u['result']['phases'] == ['q0']
                    check(actual == (transferred and inspect['parts'] < 3))
                    c['inspect', arm, at_use] += int(actual)
                c['issue', arm, at_issue] += int(q0)
                c['carry', arm, at_use] += int(transferred)
                notice = d.get('withdrawal_notice')
                if notice is not None:
                    check(notice['operation_id'] == begin['operation'] and notice['operation_version'] == k[2]
                          and set(notice['evidence_ids']) == proof
                          and review['arrival'] <= notice['available_ns'] < tick['tick_ns'])
                    c['notice', arm] += 1
                    c['false', arm] += int(not revoked)
    check(set(bound.values()) == reference.keys())

    def report(c):
        return dict(operations=c['operations'], on_time_issue=c['on_time_issue'], on_time_use=c['on_time_use'],
                    denominators={t: [c[t, g] for g in GROUPS] for t in ('issue', 'use')},
                    q0={t: {a: [c[t, a, g] for g in GROUPS] for a in arms}
                        for t, arms in [('issue', ARMS), ('carry', ARMS), ('inspect', ('probe',))]},
                    withdrawal_notice={a: dict(count=c['notice', a], false=c['false', a]) for a in ARMS})

    return dict(pins={k: sha256(v).hexdigest() for k, v in raw.items()}, group_order=list(GROUPS),
                operation_boundary='third_read_arrived_ns', issue='issued_ns', use='checked_ns',
                timely='observed probe_status running or ended', budget_ns=BUDGET_NS,
                carry='transfer without a new check, compared with actual state at use',
                inspected_output='only probe, as recorded in use.jsonl',
                all=report(results['all']), timely_observations=report(results['timely']),
                incident_phase_accuracy=None)


if __name__ == '__main__':
    result = recount()
    if sys.argv[1:] == ['--verify']:
        check(result == json.loads((HERE / 'probe_results.json').read_bytes()))
        print('probe groups and decisions reproduced')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
