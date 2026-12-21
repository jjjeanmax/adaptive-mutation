"""Recount operation ownership from the captured peer and coordinator, using only the standard library."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
import sys


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial/eve_ownership_measured'
PLAN = 'dfe9faf0110585068bf2239e26f607753f7e9006'
MODES = ('healthy', 'duplicate', 'swap', 'missing')
ARMS = ('local', 'registry', 'direct')
BUDGET = 250_000_000
PERIOD = 100_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent ownership journal, schedule, binding or timestamp')


def schedule():
    rng = Random(221201)
    for block in range(8):
        cases = [(mode, res) for mode in MODES for res in ('directory', 'file')]
        rng.shuffle(cases)
        for mode, first in cases:
            yield mode, first, block % 2


def check_calls(clock, calls, journal):
    """Verify every peer record, including the final reads and closes, before using task IDs."""
    host = peer = 0
    ids, times = clock['ids'], clock['times']
    check(clock['plan'] == PLAN and len(ids) == len(set(ids)) == 64 * 29)
    check(len(calls) == len(journal) == 64 * 26 and len(times) == 64 * 111 and times == sorted(times))
    operations = set()
    for i, (row, call) in enumerate(zip(journal, calls, strict=True)):
        session, offset = divmod(i, 26)
        version, part = divmod(offset, 12)
        lane = offset % 2
        start = session * 29
        op = 'close' if offset >= 24 else ('begin', 'current', 'inspect', 'read', 'read', 'read')[part // 2]
        request = dict(op=op, session=ids[start], task=ids[start + 1 + lane], nonce=ids[start + 3 + offset])
        if op == 'begin':
            request['resource'] = row['resource']
            operations.add(row['operation'])
        check(row == call['reply'] and row['seq'] == i + 1 and call['request'] == request)
        check(all(row[k] == v for k, v in request.items()))
        check(host <= call['sent_ns'] <= call['arrived_ns'] and peer <= row['local_ns'])
        # Two 53-sample operation cycles and two final closes after the origin.
        pair_samples = (1, 3, 11, 13, 30, 32, 42, 44, 46, 48, 50, 52)
        position = session * 111 + (version * 53 + pair_samples[part] if offset < 24 else 107 + 2 * lane)
        check(times[position:position + 2] == [call['sent_ns'], call['arrived_ns']])
        host, peer = call['arrived_ns'], row['local_ns']
        if op != 'close':
            begin = journal[i - part + lane]
            check(row['operation'] == begin['operation'] and row['resource'] == begin['resource'])
            check(row['version'] == version + 1 and row['parts'] == max(0, part // 2 - 2))
            if op == 'read':
                p = row['parts'] - 1
                content = bytes(range(64 * p, 64 * (p + 1))) if row['resource'] == 'file' else f'part{p}'.encode()
                check(row['sha256'] == sha256(content).hexdigest())
    check(len(operations) == 256)


def verify_delivery(pack, begin, current, tick, domain):
    row, receipt = pack['row'], pack['receipt']
    binding = ['fixture', begin['session'], 'one', 'pages', domain]
    pin = sha256(json.dumps(row, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()
    check(row['binding'] == receipt['binding'] == binding and receipt['receiver_clock_domain'] == domain)
    check(row['task_id'] == receipt['task_id'] == begin['task'] and receipt['decision_sha256'] == pin)
    check(row['tick_ns'] == receipt['tick_ns'] == pack['tick_ns'] == tick)
    check(receipt['observed_phase_sets'] == dict(context=row['context_only_phases'], combined=row['phases']))
    claim = row['operation_binding']
    check(claim['operation_id'] == pack['token'] and claim['operation_version'] == begin['version'])
    check(row['snapshot_ns'] == current['sent_ns'] and row['execution_evidence_id'] == current['request']['nonce'])
    check(set(pack['results']) == set(ARMS))
    for result in pack['results'].values():
        check(result['decision_sha256'] == pin and result['latest_tick_ns'] == tick)
        check(result['operation_version'] == begin['version'] and result['automatic_defender_action_authorized'] is False)
        check((result['status'] == 'current') == (result['owner_phase'] is not None))
        if result['owner_phase'] is not None:
            check(row['phases'] == [result['owner_phase']])


def evaluate(clock, calls, journal, ticks):
    check_calls(clock, calls, journal)
    check(len(ticks) == 256)
    for i, (mode, first, side) in enumerate(schedule()):
        origin = clock['times'][111 * i]
        for version in (1, 2):
            idx = 26 * i + 12 * (version - 1)
            samples = ticks[4 * i + 2 * (version - 1):4 * i + 2 * version]
            resource = first if version == 1 else ('file' if first == 'directory' else 'directory')
            actual = [r['operation'] for r in journal[idx:idx + 2]]
            claimed = [pack['token'] for pack in samples]
            expected = {'healthy': actual, 'missing': actual, 'swap': actual[::-1],
                        'duplicate': [actual[(side + version - 1) % 2]] * 2}
            check(claimed == expected[mode])
            tick = origin + version * PERIOD
            check(calls[idx + 3]['arrived_ns'] < tick)
            previous = calls[idx + 5]['arrived_ns']
            for lane, pack in enumerate(samples):
                begin = journal[idx + lane]
                check((pack['index'], pack['version'], pack['lane']) == (i, version, lane))
                check(begin['resource'] == resource)
                verify_delivery(pack, begin, calls[idx + 2 + lane], tick, clock['domain'])
                start = calls[idx + lane]['sent_ns']
                row, receipt, end = pack['row'], pack['receipt'], pack['returned_ns']
                check(calls[idx + 1]['arrived_ns'] <= row['operation_binding']['asof_ns'] < calls[idx + 2]['sent_ns'])
                check(tick <= row['issued_ns'] <= receipt['received_ns'] < calls[idx + 4]['sent_ns'])
                checked = [pack['results'][a]['checked_ns'] for a in ARMS]
                times = clock['times']
                position = 111 * i + 53 * (version - 1)
                sent, returned = position + 22 + 2 * lane, position + 34 + 4 * lane
                check(times[position + 5 + 3 * lane] == row['operation_binding']['asof_ns'])
                check(times[sent:sent + 2] == [row['issued_ns'], receipt['received_ns']])
                check(times[returned:returned + 4] == [*checked, end])
                check((pack['results']['direct']['status'] == 'readback_missing') == (mode == 'missing'))
                check(previous <= checked[0] <= checked[1] <= checked[2] <= end < calls[idx + 6]['sent_ns'])
                previous = end
                yield dict(mode=mode, correct=claimed[lane] == actual[lane], results=pack['results'],
                           elapsed=end - start, start=start, expired=end >= min(tick + PERIOD, row['valid_until_ns']))


def latency(values):
    ordered = sorted(values)
    return dict(minimum=ordered[0], median=median(ordered), p95_nearest_rank=ordered[(95 * len(ordered) - 1) // 100],
                maximum=ordered[-1])


def report(rows):
    def arm(name):
        result = {}
        for correct, label in ((True, 'correct'), (False, 'incorrect')):
            cases = [r for r in rows if r['correct'] == correct]
            accepted = [r for r in cases if r['results'][name]['owner_phase'] is not None]
            result[label] = dict(total=len(cases), accepted=len(accepted), withheld=len(cases) - len(accepted),
                                 accepted_in_budget=sum(r['elapsed'] <= BUDGET and not r['expired'] for r in accepted),
                                 statuses=Counter(r['results'][name]['status'] for r in cases))
        result['begin_to_check_ns'] = latency([r['results'][name]['checked_ns'] - r['start'] for r in rows])
        return result
    return dict(operations=len(rows), begin_to_return_ns=latency([r['elapsed'] for r in rows]),
                expired_at_return=sum(r['expired'] for r in rows), over_budget=sum(r['elapsed'] > BUDGET for r in rows),
                methods={a: arm(a) for a in ARMS})


def recount():
    raw = {f: (ROOT / f).read_bytes() for f in ('clock.json', 'calls.jsonl', 'journal.jsonl', 'ticks.jsonl')}
    logs = {Path(k).stem: [json.loads(line) for line in v.splitlines()] for k, v in raw.items() if k.endswith('.jsonl')}
    rows = list(evaluate(json.loads(raw['clock.json']), **logs))
    journal = logs['journal']
    return dict(pins={k: sha256(v).hexdigest() for k, v in raw.items()}, plan=PLAN,
                sessions=len({r['session'] for r in journal}), tasks=len({r['task'] for r in journal}),
                reads=sum(r['op'] == 'read' for r in journal), service_calls=len(journal),
                reference='Original operation token at service begin for this session, task and version',
                conditions='Seed 221201. Missing readback is withheld after receipt by the coordinator.',
                budget_ns=BUDGET, timing='Coordinator begin send to common return of all three checks',
                overall=report(rows), by_condition={m: report([r for r in rows if r['mode'] == m]) for m in MODES},
                incident_phase_accuracy=None)


if __name__ == '__main__':
    result = recount()
    if sys.argv[1:] == ['--verify']:
        check(result == json.loads((HERE / 'ownership.json').read_bytes()))
        print('Ownership counts, service outcomes and deadlines reproduced')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
