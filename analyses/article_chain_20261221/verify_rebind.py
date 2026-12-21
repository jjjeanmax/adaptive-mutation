"""Recount the second confirmation from saved peer and coordinator journals only."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys

if __package__:
    from .verify_ownership import check, latency, verify_delivery
else:
    from verify_ownership import check, latency, verify_delivery


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial/eve_rebind_measured'
PLAN = '5143efa03a1d00fc304ec58d3fa437491fbc3306'
MODES = ('healthy', 'duplicate', 'swap', 'missing', 'both_missing', 'early', 'neighbor', 'duplicate_end')
GROUPS = ('correct_running', 'correct_finished', 'wrong_task')
ARMS = ('local', 'registry', 'direct')
PERIOD, BUDGET = 100_000_000, 250_000_000


def schedule():
    rng = Random(221202)
    for block in range(6):
        cases = [(mode, res) for mode in MODES for res in ('directory', 'file')]
        rng.shuffle(cases)
        for mode, first in cases:
            yield mode, first, block % 2


def linked_calls(clock, calls, journal):
    ids, times = clock['ids'], clock['times']
    check(clock['plan'] == PLAN and len(ids) == len(set(ids)) == 96 * 33)
    check(len(calls) == len(journal) == 96 * 30 and len(times) == 96 * 135 and times == sorted(times))
    seen = set()
    peer = host = 0
    for i, (call, row) in enumerate(zip(calls, journal, strict=True)):
        session, pos = divmod(i, 30)
        start = session * 33
        req = call['request']
        check(row == call['reply'] and row['seq'] == i + 1 and all(row[k] == v for k, v in req.items()))
        check(row['session'] == ids[start] and row['nonce'] == ids[start + 3 + pos])
        check(host <= call['sent_ns'] <= call['arrived_ns'] and peer <= row['local_ns'])
        host, peer = call['arrived_ns'], row['local_ns']
        if pos >= 28:
            check(row['op'] == 'close' and row['task'] == ids[start + 1 + pos - 28])
            sample = session * 135 + 131 + (pos - 28) * 2
            check(times[sample:sample + 2] == [call['sent_ns'], host])
        else:
            check(row['version'] == 1 + pos // 14)
            if row['op'] == 'begin':
                check(row['operation'] not in seen)
                seen.add(row['operation'])
    check(len(seen) == 384)


def pair_calls(resource, early, tasks, calls, times):
    """Reconstruct both actual operations and the two independent service queries for each."""
    split = 6 if early is None else 9
    layout = [(op, j) for op in ('begin', 'current', 'inspect') for j in range(2)]
    if early is not None:
        layout.extend([('read', early)] * 3)
    layout.extend([('inspect', 0), ('inspect', 1)])
    for j in range(2):
        if j != early:
            layout.extend([('read', j)] * 3)
    reads = [[], []]
    for p, ((op, j), call) in enumerate(zip(layout, calls, strict=True)):
        row = call['reply']
        sample = (1, 3, 11, 13, 30, 32)[p] if p < 6 else 42 + (p - 6) * 2 + 8 * (p >= split + 2)
        check(times[sample:sample + 2] == [call['sent_ns'], call['arrived_ns']])
        check(row['task'] == tasks[j] and row['op'] == op and row['resource'] == resource)
        check(row['operation'] == calls[j]['reply']['operation'])
        if op == 'read':
            unit = len(reads[j])
            data = bytes(range(64 * unit, 64 * (unit + 1))) if resource == 'file' else f'part{unit}'.encode()
            check(row['sha256'] == sha256(data).hexdigest())
            reads[j].append(call)
        check(row['parts'] == len(reads[j]))
    return split, reads


def evaluate(clock, calls, journal, ticks, repeat):
    linked_calls(clock, calls, journal)
    check(len(ticks) == len(repeat) == 384)
    for i, (mode, first, side) in enumerate(schedule()):
        tasks = clock['ids'][33*i+1:33*i+3]
        for v in (1, 2):
            offset, pos, a = 30*i + 14*(v-1), 4*i + 2*(v-1), 135*i + 65*(v-1)
            batch, times = calls[offset:offset+14], clock['times'][a:a+66]
            resource = first if v == 1 else ('file' if first == 'directory' else 'directory')
            lane = (side + v - 1) % 2
            early = lane if mode in ('early', 'duplicate_end') else None
            split, reads = pair_calls(resource, early, tasks, batch, times)
            actual = [r['reply']['operation'] for r in batch[:2]]
            claimed = [r['token'] for r in ticks[pos:pos+2]]
            expected = {'duplicate': [actual[lane]] * 2, 'duplicate_end': [actual[lane]] * 2, 'swap': actual[::-1]}
            check(claimed == expected.get(mode, actual))
            tick = clock['times'][135*i] + v * PERIOD
            check(batch[3]['arrived_ns'] < tick)
            for j in range(2):
                p, q = ticks[pos+j], repeat[pos+j]
                check(all((r['index'], r['version'], r['lane']) == (i, v, j) for r in (p, q)))
                verify_delivery(p, batch[j]['reply'], batch[2+j], tick, clock['domain'])
                row, receipt, prior, result = p['row'], p['receipt'], p['results']['direct'], q['result']
                check(row['operation_binding']['asof_ns'] == times[5+3*j])
                check(tick <= row['issued_ns'] <= receipt['received_ns'] < batch[4]['sent_ns'])
                check(times[22+2*j:24+2*j] == [row['issued_ns'], receipt['received_ns']])
                check(times[34+4*j:38+4*j] == [*[p['results'][arm]['checked_ns'] for arm in ARMS], p['returned_ns']])
                k = 46 + 2*(split-6) + 4*j
                check(times[k:k+4] == [q['started_ns'], result['checked_ns'], q['issued_ns'], q['returned_ns']])
                check(result['operation_version'] == v and result['latest_tick_ns'] == tick)
                check(result['order'] > prior['order'] and result['decision_sha256'] == receipt['decision_sha256'])
                check(result['automatic_defender_action_authorized'] is False)
                check((result['status'] == 'current') == (result['owner_phase'] is not None))
                if result['owner_phase'] is not None:
                    check(row['phases'] == [result['owner_phase']])
                check((prior['status'] == 'readback_missing') == (mode in ('missing','both_missing','early','neighbor')))
                check((result['status'] == 'readback_missing') == (mode == 'both_missing'))
                # Classification uses the original begin and completion receipt, never the estimate or probe status.
                check(p['returned_ns'] < reads[j][0]['sent_ns'] and p['returned_ns'] < batch[split]['sent_ns'])
                ended = reads[j][-1]['arrived_ns'] < q['started_ns']
                check(ended or q['returned_ns'] < reads[j][0]['sent_ns'])
                check(ended == (batch[split+j]['reply']['parts'] == 3))
                group = 'wrong_task' if claimed[j] != actual[j] else ('correct_finished' if ended else 'correct_running')
                start = batch[j]['sent_ns']
                yield dict(mode=mode, group=group, first=prior['status'], second=result['status'],
                           first_to_repeat_ns=q['returned_ns'] - p['returned_ns'],
                           begin_to_repeat_ns=q['returned_ns'] - start, begin_to_first_ns=p['returned_ns'] - start,
                           expired=q['returned_ns'] >= min(tick + PERIOD, row['valid_until_ns']))


def report(rows):
    groups = {}
    for group in GROUPS:
        cases = [r for r in rows if r['group'] == group]
        counts = dict(total=len(cases))
        for stage in ('first', 'second'):
            status = Counter(r[stage] for r in cases)
            counts['carry_first' if stage == 'first' else 'repeat'] = dict(
                accepted=status['current'], withheld=len(cases)-status['current'], statuses=status)
        counts['recovered'] = sum(r['first'] != 'current' and r['second'] == 'current' for r in cases)
        counts['removed'] = sum(r['first'] == 'current' and r['second'] != 'current' for r in cases)
        groups[group] = counts
    return dict(operations=len(rows), at_repeat=groups,
                over_budget=sum(r['begin_to_repeat_ns'] > BUDGET for r in rows),
                expired_at_return=sum(r['expired'] for r in rows),
                delays={k: latency([r[k] for r in rows]) for k in ('begin_to_first_ns', 'begin_to_repeat_ns',
                                                                 'first_to_repeat_ns')})


def recount():
    raw = {f: (ROOT / f).read_bytes() for f in ('clock.json', 'calls.jsonl', 'journal.jsonl', 'ticks.jsonl', 'repeat.jsonl')}
    logs = {Path(k).stem: [json.loads(line) for line in v.splitlines()] for k, v in raw.items() if k.endswith('.jsonl')}
    rows = list(evaluate(json.loads(raw['clock.json']), **logs))
    journal = logs['journal']
    return dict(pins={k: sha256(v).hexdigest() for k, v in raw.items()}, plan=PLAN,
                sessions=len({r['session'] for r in journal}), tasks=len({r['task'] for r in journal}),
                reads=sum(r['op'] == 'read' for r in journal), service_calls=len(journal),
                reference='Original operation token at service begin and receipt of the third read for that task version',
                conditions='Seed 221202. Missing and neighbor readbacks are adapter conditions after receipt.',
                budget_ns=BUDGET, timing='Coordinator begin send to returned repeat, including first delivery',
                carry_first='Retrospective transfer of first direct check to second use without another check',
                overall=report(rows), by_condition={m: report([r for r in rows if r['mode'] == m]) for m in MODES},
                incident_phase_accuracy=None)


if __name__ == '__main__':
    result = recount()
    if sys.argv[1:] == ['--verify']:
        check(result == json.loads((HERE / 'rebind.json').read_bytes()))
        print('Rebind outcomes, peer records and deadlines reproduced')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
