"""Re-evaluate the measured endpoint series on a later grid, preserving original receipt times."""
import argparse
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
from statistics import median

from .crosscheck import read_inputs
from .study import DEPTH, FRAME, PLAN, SOURCES
from workflow_phase_review.task_replay import TaskPhaseObserver


HERE = Path(__file__).resolve().parent
PREDICTIONS_PIN = '1c44359ca3b433a8119b7cb6c569704ff84e467d0969a6add6e88393958e0ac5'
REFERENCE_PIN = 'a087e4771f0bdb0abc0b3bf7f3eebed1d2c522ea6bc7d6ec848700504d8b79a7'
STEP = 5_000_000  # ns, fixed across all enrolled tasks and conditions


def require(ok, message):
    if not ok:
        raise ValueError(message)


def predict(pair, op, events):
    tick = pair['cutoff_ns']
    ticks = {'original': tick, 'plus_5ms': tick + STEP}
    if pair['condition'] == 'late_route':
        last = max(e['received_ns'] for e in events if e['body']['source_id'] == 'egress')
        require(last > tick, 'delayed input already available')
        ticks.update(last_receipt=last, strictly_after_last_receipt=last + 1)

    observer = TaskPhaseObserver((*pair['binding'], op), SOURCES, measured_work=True)
    by_stamp = {}
    i = 0
    require(all(a['received_ns'] <= b['received_ns'] for a,b in zip(events, events[1:])),
            'receipt order differs from journal')
    for stamp in sorted(set(ticks.values())):
        while i < len(events) and events[i]['received_ns'] <= stamp:
            e = events[i]
            observer.receive(e['id'], e['body']['source_id'], e['body'], e['received_ns'])
            i += 1
        decision = observer.decide(stamp)
        require(decision['issued_ns'] is None, 'archive cannot claim live issuance')
        by_stamp[stamp] = {field:decision[field] for field in ('phases','context_only_phases','evidence_ids')}
    before = by_stamp[tick]
    saved = pair['predictions'][op]['observed']
    require((before['phases'], before['context_only_phases'], before['evidence_ids']) ==
            (saved['phases'], saved['context_only'], saved['evidence_ids']), 'original output disagrees')
    return {name:(stamp,by_stamp[stamp]) for name,stamp in ticks.items()}


def summaries(values):
    return {'min':min(values), 'median':median(values), 'max':max(values)}


def examine():
    folder = HERE / 'measured'
    _, frozen, inputs = read_inputs(folder)
    require(frozen['predictions_sha256'] == PREDICTIONS_PIN, 'unregistered observation bytes')
    predictions = {}
    for pair in inputs:
        for op, events in pair['observed_events'].items():
            require(op not in predictions, 'reused task key')
            predictions[op] = predict(pair, op, events)

    ref_bytes = (folder / 'reference.json').read_bytes()
    require(sha256(ref_bytes).hexdigest() == REFERENCE_PIN, 'reference archive changed')
    reference = json.loads(ref_bytes)
    require(reference['predictions_sha256'] == frozen['predictions_sha256'] and
            frozen['frozen_ns'] < reference['opened_ns'], 'reference freeze mismatch')
    fields = ('tasks', 'correct_singleton', 'wrong_singleton', 'ambiguous', 'excluded_truth',
              'evaluation_tick_inside_task_and_deadline')
    counts = {}
    lags, margins = [], []
    expected_digest = sha256(FRAME * DEPTH).hexdigest()
    for pair, ref in zip(inputs, reference['records'], strict=True):
        require(pair['sequence'] == ref['sequence'], 'reference belongs to different session')
        jobs = {j['operation_id']:j for j in ref['execution']}
        require(set(ref['receivers']) == {'service_record', 'exercise_record'} and
                len(jobs) == 2 and set(jobs) == set(pair['observed_events']) ==
                {rec['operation_id'] for rec in ref['receivers'].values()}, 'missing task reference')
        for role, record in ref['receivers'].items():
            require(record['digest'] == expected_digest and record['pages'] == DEPTH, 'incomplete independent readback')
            op = record['operation_id']
            outputs = predictions.pop(op)
            condition = pair['condition']
            truth = 'q0' if role == 'service_record' else ('q3' if pair['resource_kind'] == 'directory' else 'q5')
            start = jobs[op]['start_ns']
            limit = min(jobs[op]['end_ns'], start + PLAN['technical_deadline_ms'] * 1_000_000)
            if condition == 'late_route':
                lags.append(outputs['last_receipt'][0] - pair['cutoff_ns'])
                margins.append(limit - outputs['plus_5ms'][0])
            for name,(tick, row) in outputs.items():
                group = counts.setdefault(name, {}).setdefault(condition, {})
                for field in ('phases', 'context_only_phases'):
                    out = group.setdefault(field, Counter(dict.fromkeys(fields, 0)))
                    result = row[field]
                    out.update(tasks=1, correct_singleton=int(result == [truth]),
                               wrong_singleton=int(len(result) == 1 and result != [truth]),
                               ambiguous=int(len(result) > 1), excluded_truth=int(truth not in result),
                               evaluation_tick_inside_task_and_deadline=int(start <= tick < limit))
    require(not predictions, 'unmatched prediction')
    return {'pairs':len(inputs), 'tasks':2 * len(inputs), 'later_grid_offset_ns':STEP,
            'historical_reissue_ns':None, 'historical_delivery_ns':None,
            'predictions_sha256':PREDICTIONS_PIN, 'reference_sha256':REFERENCE_PIN,
            'late_route_last_receipt_minus_original_tick_ns':summaries(lags),
            'late_route_margin_after_later_tick_ns':summaries(margins),
            'by_grid_condition_arm':counts}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = examine()
    if args.verify:
        require(result == json.loads((HERE / 'late_evidence.json').read_bytes()), 'published result mismatch')
    print(json.dumps(result, indent=2))
