"""Transfer a fixed operation-history baseline between two MOLE generators."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path

from . import upstream

HERE = Path(__file__).resolve().parent
TRAIN = 'gpt53_single_day'
TEST = 'qwen36_27b_single_day'
HORIZONS = (1, 3, 8)
MODES = ('attack', 'benign')
MIN_SUPPORT = 2


def encode(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(',', ':'),
                       allow_nan=False) + '\n').encode('ascii')


def opaque(session_id):
    return sha256(session_id.encode('utf-8')).hexdigest()


def prefixes(observations):
    """Observe the next distinct simulator timestamp before closing the current group."""
    for sid, events in groupby(observations, key=lambda row: row[0]):
        history = []
        available = {}
        last = None
        for stamp, simultaneous in groupby(events, key=lambda row: row[1]):
            if last is not None and stamp <= last:
                raise ValueError('unsorted timestamps')
            last = stamp
            if len(history) in HORIZONS:
                available[len(history)] = tuple(history)
            if len(history) == HORIZONS[-1]:
                break
            bucket = []
            for _, _, service, action, multiplicity in simultaneous:
                if type(multiplicity) is not int or multiplicity < 1:
                    raise ValueError('invalid event multiplicity')
                bucket.append((service, action, multiplicity))
            history.append(tuple(sorted(bucket)))
        yield sid, available


def modes(split):
    rows = dict(upstream.sessions(split))
    if any(v not in MODES for v in rows.values()):
        raise ValueError('unknown session mode')
    return rows


def fit():
    labels = modes(TRAIN)
    seen = set()
    counts = defaultdict(Counter)
    for sid, obs in prefixes(upstream.observations(TRAIN)):
        if sid not in labels or sid in seen:
            raise ValueError('training join is not one to one')
        seen.add(sid)
        for key in obs.values():
            counts[key][labels[sid]] += 1
    return counts


def classify(support):
    if not support or support.total() < MIN_SUPPORT:
        return 'insufficient_training_support'
    if support['attack'] == support['benign']:
        return 'tied_training_votes'
    return 'attack' if support['attack'] > support['benign'] else 'benign'


def predict(folder):
    folder.mkdir(parents=True, exist_ok=False)
    counts = fit()
    # Do not open the holdout session modes here. Enrollment uses only opaque join keys.
    enrolled = set(upstream.roster(TEST))
    if not enrolled:
        raise ValueError('empty enrollment')
    rows = {opaque(sid): ['prefix_unavailable'] * len(HORIZONS) for sid in enrolled}
    if len(enrolled) != len(rows):
        raise ValueError('duplicate blinded key')
    for sid, obs in prefixes(upstream.observations(TEST)):
        if sid not in enrolled:
            raise ValueError('unenrolled or duplicate test session')
        enrolled.remove(sid)
        rows[opaque(sid)] = [classify(counts.get(obs[k])) if k in obs else 'prefix_unavailable'
                             for k in HORIZONS]
    file = folder / 'predictions.jsonl'
    with file.open('xb') as f:
        for key, predictions in sorted(rows.items()):
            f.write(encode([key, predictions]))
    seal = {'revision': upstream.MANIFEST['revision'], 'train': TRAIN, 'holdout': TEST,
            'horizons': list(HORIZONS), 'minimum_training_support': MIN_SUPPORT,
            'enrolled': len(rows), 'without_audit_rows': len(enrolled),
            'method_sha256': upstream.digest(Path(__file__)),
            'adapter_sha256': upstream.digest(Path(upstream.__file__)),
            'predictions_sha256': upstream.digest(file)}
    (folder / 'seal.json').write_bytes(encode(seal))
    return seal


def score(folder, expected):
    seal = json.loads((folder / 'seal.json').read_bytes())
    file = folder / 'predictions.jsonl'
    if (expected != seal['predictions_sha256'] or upstream.digest(file) != expected
            or seal['revision'] != upstream.MANIFEST['revision']
            or (seal['train'], seal['holdout']) != (TRAIN, TEST)
            or seal['method_sha256'] != upstream.digest(Path(__file__))
            or seal['adapter_sha256'] != upstream.digest(Path(upstream.__file__))
            or seal['horizons'] != list(HORIZONS) or seal['minimum_training_support'] != MIN_SUPPORT):
        raise ValueError('predictions or method do not match the pre-opening seal')
    labels = {opaque(sid): label for sid, label in modes(TEST).items()}
    if not labels or len(labels) != seal['enrolled']:
        raise ValueError('holdout enrollment mismatch')
    totals = dict(Counter(labels.values()))
    reasons = ('prefix_unavailable', 'insufficient_training_support', 'tied_training_votes')
    matrix = {k: {mode: dict.fromkeys((*MODES, *reasons), 0) for mode in MODES} for k in HORIZONS}
    with file.open('rb') as f:
        for line in f:
            key, predictions = json.loads(line)
            if key not in labels:
                raise ValueError('duplicate or foreign prediction')
            label = labels.pop(key)
            for k, answer in zip(HORIZONS, predictions, strict=True):
                matrix[k][label][answer] += 1
    if labels:
        raise ValueError('missing predictions')
    return {'predictions_sha256': expected, 'assigned_session_modes': totals,
            'matrix_by_observed_groups': matrix, 'constant_benign_baseline': {
                'correct': totals.get('benign', 0), 'wrong': totals.get('attack', 0)},
            'verified_phase_intervals': 0, 'task_phase_accuracy': None, 'observer_latency': None}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=('predict', 'score'))
    parser.add_argument('folder', type=Path)
    parser.add_argument('--prediction-sha256')
    args = parser.parse_args()
    if args.stage == 'score' and not args.prediction_sha256:
        parser.error('scoring requires the prediction digest fixed before opening holdout labels')
    result = predict(args.folder) if args.stage == 'predict' else score(args.folder, args.prediction_sha256)
    print(json.dumps(result, indent=2))
