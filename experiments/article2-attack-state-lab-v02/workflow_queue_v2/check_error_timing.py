"""Post hoc timing and queue states for errors on the frozen W-Q2 TEST."""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import median
import sys

from workflow_queue_v1.dataset import digest, partition, read
from .check_blank_stream import PRED_SHA, REG_SHA, RESULT_SHA
from .runtime import CODES, require
from .verify import memory_at_ticks


def describe_ns(values):
    if not values:
        return {'n': 0}
    return {'n': len(values), 'min_ns': min(values), 'median_ns': median(values), 'max_ns': max(values)}


def audit(root):
    root = Path(root)
    original = read(root / 'wq2-test-results.json', RESULT_SHA)
    forecast = read(root / 'wq2-test-predictions.json', PRED_SHA)
    reg = read(root / 'registration.json', REG_SHA)
    roster = read(root / 'roster.json', reg['roster_sha256'])
    require(reg['run_id'] == forecast['run_id'] == original['run_id']
            and original['predictions_sha256'] == PRED_SHA
            and forecast['registration_sha256'] == original['registration_sha256'] == REG_SHA,
            'wrong sealed run')
    # Validate labels, clocks, collection manifests and the complete session grid.
    rows, _, truth_sha, _ = partition(root, 'TEST', True)
    ticks = {r['tick_id']: r for r in rows}
    require(truth_sha == original['labeled_dataset_sha256'] and
            ticks.keys() == forecast['predictions'].keys(), 'sealed reference or prediction grid differs')
    counts = {c: defaultdict(Counter) for c in CODES}
    times = {c: defaultdict(list) for c in CODES}
    negative_sessions = {c: set() for c in CODES}
    for group in (g for g in reg['groups'] if g['split'] == 'TEST'):
        name = f'g{group["group"]:03d}'
        folder = root / name
        files = read(folder / 'manifest.json')['files']
        src = read(folder / 'source.json', forecast['source_sha256_by_group'][name])
        truth = {s['sid']: s['truth'] for s in read(folder / 'truth.json', files['truth.json'])['sessions']}
        for session in src['sessions']:
            sid = session['sid']
            receipts = [s['received_ns'] for s in session['samples']]
            for tick, peak in zip(session['ticks'], memory_at_ticks(session), strict=True):
                tid = f'{name}/{sid}/{tick}'
                saved = forecast['predictions'][tid]
                require(saved['history_peak'] == peak, 'causal history differs')
                row = ticks[tid]
                index = bisect_left(receipts, tick) - 1
                received = receipts[index] if index >= 0 else None
                fresh = row['sample'] is not None
                require(fresh == (peak is not None), 'admission differs')
                for code in CODES:
                    actual, point = row['Y'][code], saved['point'][code]
                    if actual is None or actual == point:
                        continue
                    kind = 'FN' if actual == 1 else 'FP'
                    k = code.lower()
                    cc, tt = counts[code], times[code]
                    iv = truth[sid][code]
                    cc['all_errors'][kind] += 1
                    cc[kind + '_registered_control'][roster[sid][code]['control']] += 1
                    if not fresh:
                        category = 'missing_failed_or_stale'
                    elif row['sample'][k] == 0:
                        category = 'fresh_zero_outstanding'
                    else:
                        category = 'fresh_positive_peak_below_2' if peak[code] < 2 else 'fresh_positive_peak_at_least_2'
                    cc[kind + '_snapshot'][category] += 1
                    if fresh:
                        depth = row['sample'][k + '_depth']
                        cc[kind + '_current_depth_and_history_peak'][f'{depth},{peak[code]}'] += 1
                    if actual == 1:
                        active = [a for a in iv if a[2] is not None and a[1] <= tick < a[2]]
                        require(bool(active), 'missing confirmed-active interval')
                        cc['FN_active_interval_count'][str(len(active))] += 1
                        if fresh and received < min(a[0] for a in active):
                            cc['FN_boundary']['receipt_before_lower_entry_bound'] += 1
                        tt['FN_since_nearest_upper_entry'].append(tick - max(a[1] for a in active))
                        tt['FN_until_nearest_lower_exit'].append(min(a[2] for a in active) - tick)
                    elif not iv:
                        cc['FP_session_and_timing']['absent_session'] += 1
                        negative_sessions[code].add(sid)
                    else:
                        returned = [a for a in iv if a[3] is not None and a[3] <= tick]
                        if returned:
                            latest = max(returned, key=lambda a: a[3])
                            cc['FP_session_and_timing']['after_confirmed_return_in_positive_session'] += 1
                            tt['FP_since_latest_upper_exit'].append(tick - latest[3])
                            if fresh and received < latest[2]:
                                cc['FP_boundary']['receipt_before_lower_exit_bound'] += 1
                        else:
                            cc['FP_session_and_timing']['other_in_positive_session'] += 1
    result = {}
    for code in CODES:
        cc = counts[code]
        for kind in ('FN', 'FP'):
            require(cc['all_errors'][kind] == original['methods']['W-Q2'][code]['ticks'][kind],
                    'error total differs from frozen score')
            for cat in ('fresh_zero_outstanding', 'fresh_positive_peak_below_2',
                        'fresh_positive_peak_at_least_2', 'missing_failed_or_stale'):
                cc[kind + '_snapshot'].setdefault(cat, 0)
        require(len(negative_sessions[code]) == original['methods']['W-Q2'][code]['sessions']['FP'],
                'whole-session false positives differ')
        result[code] = {**{k: dict(v) for k, v in cc.items()},
                        'false_positive_absent_sessions': len(negative_sessions[code]),
                        'time_from_confirmed_bounds': {k: describe_ns(v) for k, v in times[code].items()}}
    return {'scope': 'POST HOC. Descriptive timing of errors on the original W-Q2 TEST instrumented operations. '
                     'Records use the last fresh receipt strictly before each tick; uncertain reference ticks are excluded. '
                     'Queue histories, known task boundaries and controls describe this archive only.',
            'command_from_lab02': 'python -B -m workflow_queue_v2.check_error_timing <Q2_TEST_ROOT> --output <NEW_FILE>',
            'registration_sha256': REG_SHA, 'roster_sha256': reg['roster_sha256'],
            'original_predictions_sha256': PRED_SHA, 'original_results_sha256': RESULT_SHA,
            'labeled_TEST_dataset_sha256': truth_sha, 'source_dataset_sha256': original['source_dataset_sha256'],
            'model_sha256': original['model_sha256'], 'policy_sha256': original['policy_sha256'],
            'checker_sha256': digest(Path(__file__)), 'registered_ticks': len(rows), 'per_code': result}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--output', type=Path, help='write a new JSON exclusively; default is stdout')
    args = parser.parse_args()
    payload = (json.dumps(audit(args.capture), ensure_ascii=True, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()
    if args.output is None:
        sys.stdout.buffer.write(payload)
    else:
        with args.output.open('xb') as f:
            f.write(payload)
