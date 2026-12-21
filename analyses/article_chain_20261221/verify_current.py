"""Audit at actual receipt against the initial laboratory assignment, never the final destination."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from workflow_phase_review.change_trial import refresh, destination, run
from workflow_phase_review.delivery_endpoint import measure
from workflow_phase_review.evaluate import parse, require
from workflow_phase_review.lab03_bridge import diagnose_task


PINS = {
    'refresh': (refresh, '6f4ae5546f0c16e69c77478940e302c789a1b30c6d83b14cec2a9830783dfe99'),
    'destination': (destination, '7d06f927f392fbfa94fa8a705d11abed287f653bb35027d2e3866bd8745624f8'),
}


def evaluate_task(task, messages):
    cfg, obs, rows, receiver, pending = run.validate_lane(
        task, sources=refresh.SOURCES, make_events=messages, start_offset_ns=task['offset_ms']*run.MS)
    evidence, intervals = run.scenario_reference(task, cfg)
    truth = dict(intervals=intervals, evidence=evidence, online_source_ids=list(refresh.SOURCES),
                 online_evidence=obs)
    policy = dict(profile='Lab02-phase-delivery-policy/2', deadline_ns=40*run.MS, max_exclusion_risk=[0, 1],
                  layout='paired_envelope', receiver_source_id='receiver',
                  groups=[dict(binding=cfg['binding'], task_id=cfg['task_id'], group_id=cfg['task_id'])])
    result = measure([cfg], rows, truth, policy, receiver, task_bound=True, strict_stream=True)
    total = result['all']
    require(len(rows) == total['known_phase_ticks'] == cfg['tick_count'] and not pending, 'incomplete schedule')
    counts = Counter(ticks=len(rows), tasks=1)
    for arm in ('context', 'combined'):
        for outcome in ('right', 'wrong', 'ambiguous', 'not_current_in_time'):
            counts[arm + '_' + outcome] = 0
    # Cross-check using the diagnostic consumer at the original receipt time.
    for row, receipt in zip(rows, receiver['receipts'], strict=True):
        t, a = row['tick_ns'], receipt['received_ns']
        label, = (iv for iv in intervals if iv['start_ns'] <= t < iv['end_ns'])
        actual = label['phase']
        state = diagnose_task(row, enrollment=cfg, receipt=receipt, now_ns=a)['diagnostic_states']
        if task['assignment'] == 'routine':
            stop = task['ledger'][-1]['end_ns']
        else:
            stop = label['end_ns']
        valid = state is not None and a <= t + policy['deadline_ns'] and a < stop
        for arm, field in [('combined', 'phases'), ('context', 'context_only_phases')]:
            prediction = row[field]
            if len(prediction) != 1:
                outcome = 'ambiguous'
            elif prediction != [actual]:
                outcome = 'wrong'
            elif valid and state == prediction:
                outcome = 'right'
            else:
                outcome = 'not_current_in_time'
            counts[arm + '_' + outcome] += 1
        counts['new_wrong'] += (len(row['phases']) == 1 and len(row['context_only_phases']) > 1
                                and row['phases'] != [actual])
        counts['new_right'] += valid and state == [actual] and len(row['context_only_phases']) > 1
        if actual == 'q0':
            counts['routine_ticks'] += 1
            counts['routine_as_incident'] += len(row['phases']) == 1 and row['phases'] != [actual]
        else:
            counts['exercise_ticks'] += 1
            counts['exercise_as_routine'] += row['phases'] == ['q0']
    for arm in ('context', 'combined'):
        lo, hi = total[arm]['current_correct_count_bounds']
        require(lo == hi == counts[arm + '_right'] == result['task_changes']['all'][arm]['current_correct'],
                'consumer and endpoint differ')
        require(counts[arm + '_wrong'] == result['task_changes']['all'][arm]['wrong_singleton'],
                'wrong singleton count differs')
        require(counts[arm + '_ambiguous'] == result['task_changes']['all'][arm]['ambiguous'],
                'unexpected empty phase set')
        counts[arm + '_timely_but_not_current'] = total[arm]['timely_correct_count_bounds'][0] - lo
    counts['tasks_with_false_alarm'] = int(counts['routine_as_incident'] > 0)
    counts['tasks_with_miss'] = int(counts['exercise_as_routine'] > 0)
    return counts


def audit():
    out = {}
    for trial, (module, pin) in PINS.items():
        raw = (Path(run.__file__).parent / (trial + '_measured') / 'raw.jsonl').read_bytes()
        require(sha256(raw).hexdigest() == pin, 'different archive')
        groups = defaultdict(Counter)
        for line in raw.splitlines():
            task = parse(line)
            counts = evaluate_task(task, module.messages)
            groups[task['condition']].update(counts)
            groups[task['condition'] + '_' + task['assignment']].update(counts)
            groups['all'].update(counts)
        out[trial] = dict(raw_sha256=pin, groups=groups)
    return dict(reference='Scripted initial assignment by operation. Not a real phase or a final outcome.',
                horizon='Receipt, 40 ms service limit, 50 ms tick. Retrospective scoring.', trials=out)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    report = audit()
    path = HERE / 'current.json'
    if args.verify:
        require(report == parse(path.read_bytes()), 'changed receipt counts')
    else:
        payload = json.dumps(report, sort_keys=True, indent=2) + chr(10)
        with path.open('xb') as f:
            f.write(payload.encode('utf-8'))
    for key, trial in report['trials'].items():
        print(key, dict(trial['groups']['all']))
