"""Exploratory two-feature refit on the original development cohorts, followed by held-out replay."""
import argparse
from collections import Counter
import gzip
import json

from workflow_queue_admission_fit import fit
from workflow_queue_admission_fit.model import CODES, NAMES, Sensor, logit, sigmoid
from workflow_queue_admission_fit.reproduce import compare
from workflow_queue_transfer_review import design
from .audit import HERE, MODEL_SHA, TEST_REPORT_SHA, estimate, read_archives, restricted, stratified


KEEP = ('fresh', 'initial_3')
OMIT = tuple(i for i, name in enumerate(NAMES) if name not in KEEP)
CONFUSION = {(1,1): 'TP', (1,0): 'FN', (0,1): 'FP', (0,0): 'TN'}
TRANSFER = HERE.parent / 'workflow_queue_transfer_review'
TRANSFER_REPORT_PINS = {
    'measured': '56409d48a1ba4f501bfd656a3d5d637a9ded25be6d97b78e74b50752499f894f',
    'measured_qpc': '1f0b5e959579f12e025ecf46bea477bae1e2c1f05f3f893e480a8c616c779533',
}


def paired_results(rows, fitted, reference):
    head, temperature, threshold = fitted
    counts = Counter()
    disagreements = Counter()
    negative_sessions, alerted = set(), set()
    keys = set()
    for sid, tick, features, truth, negative in rows:
        key = (sid, tick)
        if key in keys:
            raise ValueError('duplicate tick for this session')
        keys.add(key)
        p = sigmoid(logit(head, features) / temperature)
        point = int(p >= threshold)
        counts[CONFUSION.get((truth,point), 'unknown')] += 1
        if negative:
            negative_sessions.add(sid)
            if point:
                alerted.add(sid)
        for mode, value in reference[key].items():
            disagreements[mode] += int(point != value)
    if keys != reference.keys():
        raise ValueError('prediction roster differs from the original receiver roster')
    return {'ticks': len(keys), 'sessions': len({s for s, _ in keys}),
            'confusion': {name: counts[name] for name in ('TP', 'FN', 'FP', 'TN', 'unknown')},
            'differences_from_received_binary': dict(disagreements),
            'negative_sessions': len(negative_sessions), 'negative_sessions_marked': len(alerted)}


def receiver_rows(raw, code):
    original = {}
    for group in raw:
        for _, actor, mode, tick, _, a, b, *_ in group['events']:
            modes = original.setdefault((group['sid'][actor], tick), {})
            if mode in modes:
                raise ValueError('duplicate archived output')
            modes[mode] = {'A': a, 'B': b}[code]
    if any(set(modes) != {'fit','q4'} for modes in original.values()):
        raise ValueError('missing frozen comparator')
    return original


def transfer_rows(folder):
    # External messages are recorded outputs of the original deployed methods only.
    # The two-feature model is reconstructed later from causal source prefixes.
    report_file = folder / 'result.json'
    if fit.sha(report_file) != TRANSFER_REPORT_PINS[folder.name]:
        raise ValueError('transfer report digest mismatch')
    pins = json.loads(report_file.read_bytes())['input_sha256']
    if len(pins) != 96:
        raise ValueError('incomplete transfer roster')
    rows = {c: [] for c in CODES}
    received = {c: {} for c in CODES}
    for name, digest in sorted(pins.items()):
        path = folder / name
        if fit.sha(path) != digest:
            raise ValueError('changed transfer capture')
        with gzip.open(path, 'rt', encoding='utf-8') as file:
            group = json.load(file)
        sid, epoch = group['sid'], group['epoch']
        intervals = {c: [call[4:] for call in group['calls'] if call[1:3] == [c,3]] for c in CODES}
        for _, mode, t, _, emitted in group['external']:
            for c in CODES:
                values = received[c].setdefault((sid,t), {})
                if mode in values:
                    raise ValueError('duplicate external output')
                values[mode] = emitted['point'][c]
        sensor = Sensor(sid, epoch)
        reads = iter(group['source_reads'])
        row = next(reads, None)
        for k in range(1, design.TICKS+1):
            t = k * design.PERIOD
            while row is not None and row[1] < t:
                source, ingress, rev, items = row
                if sensor.receive(sid, epoch, rev, source, ingress, items) != 'queued':
                    raise ValueError('invalid own source snapshot')
                row = next(reads, None)
            x = sensor.features(t)
            for c in CODES:
                rows[c].append((sid, t, x[c], fit.label(intervals[c],t), not intervals[c]))
                if set(received[c][sid,t]) != {'fit','rule'}:
                    raise ValueError('missing external comparator')
    return rows, received


def run():
    _, data, raw = read_archives()
    results = {'analysis': 'exploratory retrospective replay; no model promotion',
               'model_sha256': MODEL_SHA, 'original_test_report_sha256': TEST_REPORT_SHA,
               'transfer_report_sha256': TRANSFER_REPORT_PINS, 'retained_features': list(KEEP),
               'heads': {}, 'original_test': {}, 'transfer_replay': {}}
    fitted = {}
    for c in CODES:
        train, cal, policy = (restricted(data[split][c], OMIT) for split in fit.SPLITS)
        h, temp, cutoff = fitted[c] = estimate(train, cal, policy)
        results['heads'][c] = {
            'temperature': temp, 'threshold': cutoff, 'intercept': h['intercept'],
            'parameters': {name: {field: h[field][NAMES.index(name)] for field in ('mean','scale','weights')}
                           for name in KEEP},
            'known_training_labels': h['train_known_negative'] + h['train_known_positive'],
            'train_objective': h['train_objective'], 'solver': 'registered Newton with line search',
        }
        test = restricted(data['TEST'][c], OMIT)
        metrics = stratified(test, h, temp, cutoff)['strata']['all']
        results['original_test'][c] = {
            **paired_results(test, fitted[c], receiver_rows(raw,c)),
            'log_loss': metrics['log_loss'], 'Brier': metrics['Brier'],
        }
    for folder in TRANSFER_REPORT_PINS:
        rows, originals = transfer_rows(TRANSFER/folder)
        results['transfer_replay'][folder] = {
            c: paired_results(restricted(rows[c],OMIT), fitted[c], originals[c]) for c in CODES}
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='create a new result file')
    args = parser.parse_args()
    result = run()
    path = HERE / 'minimal_v1.json'
    if args.write:
        with path.open('x', encoding='utf-8', newline='\n') as out:
            json.dump(result, out, indent=2, allow_nan=False)
            out.write('\n')
    else:
        compare(json.loads(path.read_bytes()), result, path.name)
    print(json.dumps({name: result[name] for name in ('original_test','transfer_replay')}, allow_nan=False))
