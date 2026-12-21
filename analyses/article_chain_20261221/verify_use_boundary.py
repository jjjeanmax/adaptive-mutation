"""Recount operation validity at the use boundary from saved peer and coordinator journals only."""
from itertools import product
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
ROOT = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial/eve_use_boundary_measured'
PLAN = '079749b14feef8ed955ff9384349de11f291422f'
MODES = ('before', 'after')
ARMS = ('local', 'registry', 'direct')
PERIOD, BUDGET = 100_000_000, 250_000_000


def schedule():
    rng = Random(221203)
    for _ in range(6):
        cases = list(product(MODES, ('directory', 'file'), (0, 1), (0, 1)))
        rng.shuffle(cases)
        yield from cases


def linked_calls(clock, calls, journal):
    ids, times = clock['ids'], clock['times']
    check(clock['plan'] == PLAN and len(ids) == len(set(ids)) == 96 * 37)
    check(len(calls) == len(journal) == 96 * 34 and len(times) == 96 * 143 and times == sorted(times))
    seen = set()
    peer = host = 0
    for i, (call, row) in enumerate(zip(calls, journal, strict=True)):
        session, pos = divmod(i, 34)
        start = session * 37
        req = call['request']
        check(row == call['reply'] and row['seq'] == i + 1 and all(row[k] == v for k, v in req.items()))
        check(row['session'] == ids[start] and row['nonce'] == ids[start + 3 + pos])
        check(host <= call['sent_ns'] <= call['arrived_ns'] and peer <= row['local_ns'])
        host, peer = call['arrived_ns'], row['local_ns']
        if pos >= 32:
            check(row['op'] == 'close' and row['task'] == ids[start + 1 + pos - 32])
            sample = session * 143 + 139 + (pos - 32) * 2
            check(times[sample:sample + 2] == [call['sent_ns'], host])
        else:
            check(row['version'] == 1 + pos // 16)
            if row['op'] == 'begin':
                check(row['operation'] not in seen)
                seen.add(row['operation'])
    check(len(seen) == 384)


def pair_calls(resource, mode, lane, tasks, calls, times):
    """Match both lanes and all three read hashes before deriving the outcome."""
    layout = [(op, j) for op in ('begin', 'current', 'inspect') for j in range(2)]
    reads_first = [('read', lane)] * 3
    inspect = [('inspect', 0), ('inspect', 1)]
    layout.extend(reads_first + inspect if mode == 'before' else inspect + reads_first)
    layout.extend([('use', 0), ('use', 1)] + [('read', 1-lane)] * 3)
    reads = [[], []]
    positions = (1, 3, 11, 13, 30, 32, 42, 44, 46, 48, 50, 55, 61, 64, 66, 68)
    for (op, j), call, sample in zip(layout, calls, positions, strict=True):
        row = call['reply']
        check(times[sample:sample + 2] == [call['sent_ns'], call['arrived_ns']])
        check(row['task'] == tasks[j] and row['op'] == op and row['resource'] == resource)
        check(row['operation'] == calls[j]['reply']['operation'])
        if op == 'read':
            unit = len(reads[j])
            data = bytes(range(64 * unit, 64 * (unit + 1))) if resource == 'file' else f'part{unit}'.encode()
            check(row['sha256'] == sha256(data).hexdigest())
            reads[j].append(call)
        check(row['parts'] == len(reads[j]))
    return reads


def evaluate(clock, calls, journal, ticks, repeat):
    linked_calls(clock, calls, journal)
    check(len(ticks) == len(repeat) == 384)
    for i, (mode, first, side, ordinary) in enumerate(schedule()):
        tasks = clock['ids'][37*i+1:37*i+3]
        for v in (1, 2):
            offset, pos, a = 34*i + 16*(v-1), 4*i + 2*(v-1), 143*i + 69*(v-1)
            batch, times = calls[offset:offset+16], clock['times'][a:a+70]
            resource = first if v == 1 else ('file' if first == 'directory' else 'directory')
            lane = (side + v - 1) % 2
            reads = pair_calls(resource, mode, lane, tasks, batch, times)
            tick = clock['times'][143*i] + v * PERIOD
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
                use = batch[11+j]
                k = 52 + 6*j
                check(times[k:k+6] == [q['started_ns'], result['checked_ns'], q['issued_ns'],
                                        use['sent_ns'], use['arrived_ns'], q['returned_ns']])
                check(result['operation_version'] == v and result['latest_tick_ns'] == tick)
                check(result['order'] > prior['order'] and result['decision_sha256'] == receipt['decision_sha256'])
                check(result['automatic_defender_action_authorized'] is False)
                check((result['status'] == 'current') == (result['owner_phase'] is not None))
                if result['owner_phase'] is not None:
                    check(row['phases'] == [result['owner_phase']])
                start = batch[j]['sent_ns']
                token = batch[j]['reply']['operation']
                use_record = use['reply']
                check(p['token'] == token == use_record['expected_token'])
                check(use_record['expected_version'] == v and use_record['expected_resource'] == resource)
                check(use_record['digest'] == receipt['decision_sha256'])
                check(use_record['admitted'] is q['admitted'] and type(q['admitted']) is bool)
                check(use_record['eligible'] is (result['status'] == 'current' and q['issued_ns'] < tick + PERIOD))
                # Ground truth uses service order only. Neither a status nor the
                # reported admission defines completion. No later read revises an earlier check.
                third = reads[j][2]['reply']['seq']
                snapshot = batch[(9 if mode == 'before' else 6)+j]['reply']['seq']
                finished = third < use_record['seq']
                check(finished == (lane == j) and (third < snapshot) == (finished and mode == 'before'))
                check(p['returned_ns'] < batch[6]['sent_ns'] and p['returned_ns'] < reads[j][0]['sent_ns'])
                check(use['arrived_ns'] < reads[j][0]['sent_ns'] or reads[j][-1]['arrived_ns'] < use['sent_ns'])
                role = 'routine' if j == (ordinary+v-1) % 2 else 'exercise'
                yield dict(mode=mode, role=role, resource=resource, finished=finished,
                           carry_direct=prior['owner_phase'] is not None, recheck=result['owner_phase'] is not None,
                           use=q['admitted'], expired=q['returned_ns'] >= min(tick + PERIOD, row['valid_until_ns']),
                           delays_ns=dict(begin_to_first=p['returned_ns'] - start,
                                          begin_to_recheck_issue=q['issued_ns'] - start,
                                          begin_to_use_return=q['returned_ns'] - start,
                                          recheck_issue_to_return=q['returned_ns'] - q['issued_ns'],
                                          use_roundtrip=use['arrived_ns'] - use['sent_ns']))


def report(rows):
    by_state = {}
    for finished in (False, True):
        group = [r for r in rows if r['finished'] == finished]
        counts = {method: sum(r[method] for r in group) for method in ('carry_direct', 'recheck', 'use')}
        counts['total'] = len(group)
        counts['recheck_removed'] = sum(r['carry_direct'] and not r['recheck'] for r in group)
        counts['use_removed'] = sum(r['recheck'] and not r['use'] for r in group)
        by_state['finished' if finished else 'running'] = counts
    delays = {key: latency([r['delays_ns'][key] for r in rows]) for key in rows[0]['delays_ns']}
    return dict(operations=len(rows), admitted_at_use=by_state, delays_ns=delays,
                first_misses=sum(not r['carry_direct'] for r in rows),
                over_budget=sum(r['delays_ns']['begin_to_use_return'] > BUDGET for r in rows),
                expired_at_return=sum(r['expired'] for r in rows))


def recount():
    raw = {f: (ROOT / f).read_bytes() for f in ('clock.json', 'calls.jsonl', 'journal.jsonl', 'ticks.jsonl', 'repeat.jsonl')}
    logs = {Path(k).stem: [json.loads(line) for line in v.splitlines()] for k, v in raw.items() if k.endswith('.jsonl')}
    rows = list(evaluate(json.loads(raw['clock.json']), **logs))
    journal = logs['journal']
    return dict(pins={k: sha256(v).hexdigest() for k, v in raw.items()}, plan=PLAN,
                sessions=len({r['session'] for r in journal}), tasks=len({r['task'] for r in journal}),
                reads=sum(r['op'] == 'read' for r in journal), service_calls=len(journal),
                reference='Sequence of the third read and the diagnostic use on the same operation at the peer',
                conditions='Seed 221203. Before and after refer to completion relative to the second service snapshot.',
                budget_ns=BUDGET, timing='Coordinator begin send to use return, including both earlier checks',
                carry_direct='Retrospective transfer of first direct response to the diagnostic use',
                recheck='Retrospective transfer of recheck result to the same diagnostic use',
                overall=report(rows), by_condition={m: report([r for r in rows if r['mode'] == m]) for m in MODES},
                by_role={m: report([r for r in rows if r['role'] == m]) for m in ('routine', 'exercise')},
                by_resource={m: report([r for r in rows if r['resource'] == m]) for m in ('directory', 'file')},
                incident_phase_accuracy=None)


if __name__ == '__main__':
    result = recount()
    if sys.argv[1:] == ['--verify']:
        check(result == json.loads((HERE / 'use_boundary.json').read_bytes()))
        print('Use-boundary outcomes, service records and deadlines reproduced')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
