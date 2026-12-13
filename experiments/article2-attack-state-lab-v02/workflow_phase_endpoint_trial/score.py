"""Replay the sealed observations first, then assess predictions against separate receiver ledgers."""
import argparse
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
import tempfile

from .study import DEPTH, FRAME, HERE, PLAN, ROLES, SOURCES, encode, write
from workflow_phase_review.evaluate import require
from workflow_phase_review.relation import PHASES
from workflow_phase_review.task_replay import WORK_INPUT, replay

ARMS = ('route_and_work', 'route_only', 'ticket_and_work')


def verify_archive(rows, field):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        roster, receipts = [], {}
        for pair in rows:
            tick = pair['cutoff_ns']
            for op, events in pair[field].items():
                owner = {'binding': pair['binding'], 'task_id': op}
                roster.append({**owner, 'origin_ns': tick - 1, 'period_ns': 1, 'tick_count': 1})
                for event in events:
                    ref, body = event['id'], event['body']
                    require(ref not in receipts and all(body[k] == v for k,v in owner.items()), 'invalid owner')
                    raw = ref + '.json'
                    rcpt = {'profile': 'Lab02-task-observation-receipt/1', 'evidence_id': ref, **owner,
                            'source_id': body['source_id'], 'available_ns': event['received_ns'],
                            'observation_sha256': write(root / raw, encode(body))}
                    receivers_file = ref + '.receipt'
                    receipts[ref] = {'file': receivers_file, 'observation_file': raw, 'source_id': body['source_id'],
                                     'sha256': write(root / receivers_file, encode(rcpt))}
        pin = write(root / 'observations.json', encode({'profile': WORK_INPUT, 'sources': SOURCES,
                    'roster_sha256': write(root / 'roster.json', encode(roster)), 'online_evidence': receipts}))
        forecasts = list(replay(root, pin))
    mode = {'observed_events': 'observed', 'ticket_events': 'ticket'}[field]
    by_task = {r['task_id']: r for r in forecasts}
    require(len(by_task) == len(forecasts) == len(roster), 'missing archived decision')
    for pair in rows:
        for op, modes in pair['predictions'].items():
            replayed, stored = by_task[op], modes[mode]
            require(replayed['binding'] == pair['binding'] and replayed['tick_ns'] == pair['cutoff_ns'] and
                    replayed['phases'] == stored['phases'] and replayed['context_only_phases'] == stored['context_only']
                    and replayed['evidence_ids'] == stored['evidence_ids'] and replayed['issued_ns'] is None,
                    'sealed file replay differs from the original prediction')
    return pin


def audit(folder):
    frozen = json.loads((folder / 'freeze.json').read_bytes())
    raw = (folder / 'predictions.jsonl').read_bytes()
    require(frozen['predictions_sha256'] == sha256(raw).hexdigest() and
            frozen['plan_sha256'] == sha256((HERE / 'plan.json').read_bytes()).hexdigest(), 'freeze mismatch')
    rows = [json.loads(s) for s in raw.splitlines()]
    pinned = {arm: verify_archive(rows, arm) for arm in ('observed_events','ticket_events')}
    reference = json.loads((folder / 'reference.json').read_bytes())
    require(reference['predictions_sha256'] == frozen['predictions_sha256'] and
            frozen['frozen_ns'] < reference['opened_ns'], 'reference opened before freeze')
    digest = sha256(FRAME * DEPTH).hexdigest()
    counts = {cond: {arm: Counter() for arm in ARMS} for cond in PLAN['conditions']}
    expected = {(k,c): PLAN['pairs_per_cell'] for k in PLAN['resources'] for c in counts}
    require(Counter((r['resource_kind'],r['condition']) for r in rows) == expected, 'cell allocation differs')
    require(len({r['binding'][1] for r in rows}) == len(rows), 'repeated session')
    for i, (row, ref) in enumerate(zip(rows, reference['records'], strict=True)):
        require(i == ref['sequence'] == row['sequence'], 'unexpected session order')
        tick = row['cutoff_ns']
        actual = {v['operation_id']: r for r, v in ref['receivers'].items()}
        jobs = {j['operation_id']: j for j in ref['execution']}
        require(set(actual) == set(jobs) == set(row['predictions']) and len(actual) == len(ROLES) == 2,
                'incomplete task join')
        require(max(j['start_ns'] for j in jobs.values()) <= tick < min(j['end_ns'] for j in jobs.values()),
                'pair not concurrent at scheduled observation')
        for op, role in actual.items():
            dest = ref['receivers'][role]
            require(dest['digest'] == digest and dest['pages'] == DEPTH, 'wrong independent readback')
            truth = 'q0' if role == 'service_record' else ('q3' if row['resource_kind'] == 'directory' else 'q5')
            for arm in ARMS:
                prediction = row['predictions'][op]['ticket' if arm == 'ticket_and_work' else 'observed']
                phases = prediction['context_only' if arm == 'route_only' else 'phases']
                issued = prediction['issued_ns']
                require(tick <= issued < frozen['frozen_ns'], 'unmeasured or invalid original issuance')
                correct = phases == [truth]
                singleton = len(phases) == 1
                timely = issued < min(jobs[op]['end_ns'], jobs[op]['start_ns'] + PLAN['technical_deadline_ms'] * 1000000)
                counts[row['condition']][arm].update(tasks=1, correct_singleton=int(correct),
                         correct_issued_in_window=int(correct and timely), wrong_singleton=int(singleton and not correct),
                         ambiguous=int(not singleton), excluded_truth=int(truth not in phases))
    return {'pairs': len(rows), 'tasks': 2 * len(rows), 'independent_corporate_phase_intervals': 0,
            'predictions_sha256': frozen['predictions_sha256'], 'archive_pins': pinned, 'by_condition': counts}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = audit(args.folder)
    if args.verify:
        require(result == json.loads((args.folder / 'result.json').read_bytes()), 'published result differs')
    print(json.dumps(result, indent=2))
