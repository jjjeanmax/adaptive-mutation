"""Fit on TRAIN/CALIBRATION, select on POLICY, freeze predictions, then score TEST."""
import argparse
from hashlib import sha256
import json
import math
from pathlib import Path

from .admission import CODES, load_partition
from .training import fit_calibrated, load_model, probabilities, save_model

FEATURE = {'A': 'directory_fd_count', 'B': 'file_fd_count'}
PROGRESS = {'A':'directory_progressed_fd_count', 'B':'file_progressed_fd_count'}
METHODS = ('W5', 'descriptor_present', 'progress_present', 'always_absent')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def code_pins():
    return {name: digest(Path(__file__).with_name(name))
            for name in ('study.py', 'head.py', 'dataset.py', 'training.py', 'admission.py')}


def write(path, value):
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, allow_nan=False)
        stream.write('\n')


def read(path):
    return json.loads(path.read_bytes())


def session(row):
    return row['component_id'] + '/' + row['identity']['parent_server_session_id']


def decide(prob, pair):
    if prob is None or pair is None:
        return None
    if prob >= pair[1]:
        return 1
    return 0 if prob <= pair[0] else None


def evaluate(cells, absent):
    # Missing reference, eligible-source refusal and a wrong answer are distinct.
    counts = [[0, 0, 0] for _ in range(3)]
    false_sessions = set()
    seen = set()
    for key, truth, answer in cells:
        seen.add(key)
        counts[2 if truth is None else truth][2 if answer is None else answer] += 1
        if key in absent:
            if truth != 0:
                raise ValueError('certified absence inconsistent with per-tick truth')
            if answer == 1:
                false_sessions.add(key)
    if not absent <= seen:
        raise ValueError('absent session absent from decision inventory')
    known = sum(counts[0]) + sum(counts[1])
    return dict(matrix_truth0_1_unknown_by_answer0_1_refusal=counts, known=known,
                unknown_truth=sum(counts[2]), accepted_known=known-counts[0][2]-counts[1][2],
                correct=counts[0][0]+counts[1][1], active=sum(counts[1]), hits=counts[1][1],
                absent_sessions=len(absent), false_sessions=len(false_sessions))


def criteria(m):
    supported = m['active'] > 0 and m['known'] > 0 and m['absent_sessions'] > 0
    return (supported and 20*m['false_sessions'] <= m['absent_sessions']
            and 10*m['accepted_known'] >= 7*m['known'])


def choose(rows, scores, code, absent):
    prepared = [(session(r), r['Y'][code], scores[r['tick_id']][code]) for r in rows]
    best_key, best_pair = None, None
    for low in range(20):
        for high in range(low+1, 21):
            pair = (low/20, high/20)
            m = evaluate(((sid, y, decide(p, pair)) for sid, y, p in prepared), absent)
            if criteria(m):
                key = (m['hits'], m['correct'], -m['false_sessions'], m['accepted_known'], -low, -high)
                if best_key is None or key > best_key:
                    best_key, best_pair = key, pair
    return best_pair


def prepare(root):
    if any((root / p).exists() for p in ('g032', 'w5-model.json','w5-policy.json')):
        raise ValueError('fit must precede TEST acquisition and have a fresh output namespace')
    model = fit_calibrated(root)
    policy = load_partition(root, 'POLICY', with_truth=True)
    record = policy.record()
    calibration_end = model.record()['calibration']['CALIBRATION_component_reference_intervals'].values()
    policy_bounds = record['provenance']['component_reference_intervals'].values()
    if min(b[0] for b in policy_bounds) <= max(b[1] for b in calibration_end):
        raise ValueError('POLICY overlaps calibration')
    scores = probabilities(model, policy)
    thresholds = {c: choose(record['rows'], scores, c,
                    set(record['provenance']['absent_sessions_by_code'][c])) for c in CODES}
    pin = save_model(root / 'w5-model.json', model)
    frozen = dict(model_sha256=pin, thresholds=thresholds, POLICY_dataset_sha256=policy.sha256,
                  policy_end=max(b[1] for b in policy_bounds),
                  registration_sha256=digest(root / 'registration.json'),
                  protocol_sha256=digest(Path(__file__).with_name('protocol.json')),
                  scoring_sha256=digest(Path(__file__)), implementation_sha256=code_pins())
    write(root / 'w5-policy.json', frozen)
    return dict(model_sha256=pin, policy_sha256=digest(root/'w5-policy.json'), thresholds=thresholds)


def sealed(root, pin):
    path = root/'w5-policy.json'
    if digest(path) != pin:
        raise ValueError('policy seal mismatch')
    policy = read(path)
    if (policy['registration_sha256'] != digest(root/'registration.json')
            or policy['implementation_sha256'] != code_pins()
            or policy['scoring_sha256'] != digest(Path(__file__))
            or policy['protocol_sha256'] != digest(Path(__file__).with_name('protocol.json'))):
        raise ValueError('implementation, registration or protocol changed after freeze')
    return policy


def predict(root, pin):
    policy = sealed(root, pin)
    model = load_model(root/'w5-model.json', policy['model_sha256'])
    data = load_partition(root, 'TEST', with_truth=False)
    rec = data.record()
    if min(b[0] for b in rec['provenance']['component_reference_intervals'].values()) <= policy['policy_end']:
        raise ValueError('test does not follow policy')
    scores = probabilities(model, data)
    outputs = {}
    for r in rec['rows']:
        tid = r['tick_id']
        outputs[tid] = {'probabilities': scores[tid], 'W5': {
            c: decide(scores[tid][c], policy['thresholds'][c]) for c in CODES},
            'descriptor_present': {c: (int(r['X'][FEATURE[c]] > 0) if r['source_eligible'] else None)
                                    for c in CODES},
            'progress_present': {c: (int(r['X'][PROGRESS[c]] > 0) if r['source_eligible'] else None) for c in CODES},
            'always_absent': {c: 0 for c in CODES}}
    file = root/'w5-test-predictions.json'
    write(file, dict(policy_sha256=pin, source_dataset_sha256=data.sha256,
                     mode='causal_as_of_replay', predictions=outputs))
    return dict(predictions_sha256=digest(file), ticks=len(outputs))


def score(root, pin, pred_pin):
    policy = sealed(root, pin)
    file = root/'w5-test-predictions.json'
    if digest(file) != pred_pin:
        raise ValueError('predictions changed after freeze')
    saved = read(file)
    if (saved['policy_sha256'] != pin or
            saved['source_dataset_sha256'] != load_partition(root, 'TEST').sha256):
        raise ValueError('prediction source or policy mismatch')
    record = load_partition(root, 'TEST', with_truth=True).record()
    rows = record['rows']
    if set(saved['predictions']) != {r['tick_id'] for r in rows}:
        raise ValueError('test tick coverage mismatch')
    metrics = {}
    for method in METHODS:
        metrics[method] = {}
        for c in CODES:
            cells = [(session(r), r['Y'][c], saved['predictions'][r['tick_id']][method][c]) for r in rows]
            absent = set(record['provenance']['absent_sessions_by_code'][c])
            metrics[method][c] = evaluate(cells, absent)
    result = dict(thresholds=policy['thresholds'], policy_sha256=pin, predictions_sha256=pred_pin,
                  model_sha256=policy['model_sha256'], metrics=metrics, groups=len({r['component_id'] for r in rows}),
                  sessions=len({session(r) for r in rows}), ticks=len(rows),
                  source_eligible_ticks=sum(r['source_eligible'] for r in rows),
                  passed=all(criteria(m) and 10*m['hits'] >= 9*m['active'] for m in metrics['W5'].values()))
    write(root/'w5-test-results.json', result)
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('stage', choices=('prepare','predict','score'))
    p.add_argument('root', type=Path)
    p.add_argument('--policy-sha')
    p.add_argument('--prediction-sha')
    a = p.parse_args()
    if a.stage == 'prepare':
        out = prepare(a.root)
    elif a.stage == 'predict':
        out = predict(a.root, a.policy_sha)
    else:
        out = score(a.root, a.policy_sha, a.prediction_sha)
    print(json.dumps(out, indent=2))
