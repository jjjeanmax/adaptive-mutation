"""Independently score sealed, binary FD2 TEST decisions against the session task roster."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import math
from pathlib import Path

from workflow_fd_v2.admission import CODES, _read, _registration, _sessions, read_partition, require


def binary(value):
    return type(value) is int and value in (0, 1)


def probability(value):
    return type(value) in (float, int) and math.isfinite(value) and 0 <= value <= 1


def matrix():
    return [[0, 0] for _ in range(3)]


def summarize(confusion):
    (tn, fp), (fn, tp), (unknown_zero, unknown_one) = confusion
    known, unknown = tn + fp + fn + tp, unknown_zero + unknown_one
    return {
        'TN': tn, 'FP': fp, 'FN': fn, 'TP': tp, 'known': known,
        'truth_unknown_answer_0': unknown_zero, 'truth_unknown_answer_1': unknown_one,
        'issued': known + unknown, 'error_on_known': (fp + fn) / known if known else None,
        'recall_on_known_active': tp / (tp + fn) if tp + fn else None,
        'false_positive_rate_on_known_absent': fp / (tn + fp) if tn + fp else None,
    }


def score_stream(rows, predictions, session_truth, policy):
    """Keep unknown reference times, data outages and late/early positives on the grid."""
    inventory = {row['tick_id']: row for row in rows}
    require(len(inventory) == len(rows) and inventory and set(inventory) == set(predictions),
            'prediction and source inventories must cover all unique registered ticks')
    sessions = {row['component_id'] + '/' + row['identity']['parent_server_session_id'] for row in rows}
    require(set(session_truth) == sessions, 'certified session truth inventory differs')
    results = {}
    for code in CODES:
        by_basis = {k: matrix() for k in ('fresh_w5', 'train_prevalence')}
        by_reason = {}
        ticks = matrix()
        details = {sid: matrix() for sid in sessions}
        config = policy['codes'][code]
        cutoff = config['threshold']
        fallback = policy['train_prevalence'][code]
        require(probability(fallback) and probability(cutoff), 'invalid frozen policy')
        for tid, row in inventory.items():
            saved = predictions[tid]
            point = saved['point']
            y = row['Y'][code]
            require(set(point) == set(CODES) and binary(point[code]), 'each tick requires two binary decisions')
            require(y is None or binary(y), 'invalid tick reference')
            gaps = row['source_gaps']
            require(type(row['source_eligible']) is bool and len(gaps) <= 1
                    and row['source_eligible'] == (not gaps), 'invalid source health')
            cause = gaps[0] if gaps else None
            basis = 'train_prevalence' if gaps else 'fresh_w5'
            require(saved['decision_basis'] == basis and saved['reason'] == cause,
                    'source and decision basis differ')
            require(saved['policy_budget_feasible'][code] is config['budget_feasible'],
                    'policy feasibility differs')
            p = saved['measured_probability'][code]
            if gaps:
                require(p is None and saved['assumed_prevalence'][code] == fallback,
                        'fallback must identify TRAIN prevalence without a measured probability')
                p = fallback
            else:
                require(probability(p) and saved['assumed_prevalence'] is None, 'invalid measured score')
            require(point[code] == int(p >= cutoff), 'binary decision differs from the frozen threshold')
            i = 2 if y is None else y
            j = point[code]
            sid = row['component_id'] + '/' + row['identity']['parent_server_session_id']
            ticks[i][j] += 1
            details[sid][i][j] += 1
            by_basis[basis][i][j] += 1
            by_reason.setdefault(cause or 'fresh', matrix())[i][j] += 1

        ever_confusion = matrix()
        timing = Counter()
        for sid, cm in details.items():
            label = session_truth[sid][code]
            require(label is None or binary(label), 'invalid session reference')
            (tn, fp), (fn, tp), (_, unknown_ones) = cm
            if label == 0:
                require(tn+fp == sum(map(sum, cm)), 'certified absence inconsistent with tick reference')
            if label is None:
                require(not fn and not tp, 'active tick proves session presence')
            any_point = int(any(r[1] for r in cm))
            ever_confusion[2 if label is None else label][any_point] += 1
            if label == 1:
                timing['confirmed_active_sessions'] += 1
                if fn+tp:
                    timing['sessions_with_known_active_tick'] += 1
                    timing['detected_on_known_active_tick'] += int(tp > 0)
                    timing['missed_all_known_active_ticks'] += int(tp == 0)
                else:
                    timing['no_known_active_tick'] += 1
                if tp == 0:
                    if unknown_ones:
                        timing['no_verified_hit_but_positive_on_unknown_tick'] += 1
                    else:
                        timing['no_positive_on_any_potentially_active_tick'] += 1
                    if fp and not unknown_ones:
                        timing['positive_only_at_known_inactive_times'] += 1
        timing_names = ('confirmed_active_sessions', 'sessions_with_known_active_tick',
                        'detected_on_known_active_tick', 'missed_all_known_active_ticks',
                        'no_known_active_tick', 'no_verified_hit_but_positive_on_unknown_tick',
                        'no_positive_on_any_potentially_active_tick', 'positive_only_at_known_inactive_times')
        results[code] = {
            'all_registered_ticks': summarize(ticks),
            'ticks_by_decision_basis': {k:summarize(v) for k,v in by_basis.items()},
            'ticks_by_source_status': {k:summarize(v) for k,v in sorted(by_reason.items())},
            'session_ever_present_vs_any_positive': summarize(ever_confusion),
            'within_session_timing': {k:timing[k] for k in timing_names},
        }
    return {'registered_ticks':len(rows), 'issued_tick_code_decisions':len(rows)*len(CODES),
            'sessions':len(sessions), 'point_coverage_all_ticks':1.0, 'per_code':results}


def certified_sessions(root, groups, registration, provenance):
    """Require the sealed assignment and independent completed execution receipts to agree."""
    roster, _ = _read(root/'roster.json', registration['roster_sha256'])
    result = {}
    for i, group in groups.items():
        if group['split'] != 'TEST':
            continue
        key = f'g{i:03d}'
        truth, _ = _read(root/key/'truth.json', provenance['files'][key]['truth'])
        for sid, row in _sessions(truth['sessions']).items():
            labels = {}
            for c in CODES:
                intervals = row['truth'][c]
                complete = row['roster_complete']
                require(type(complete) is bool, 'explicit truth completeness required')
                expected = roster[sid][c]['present']
                require(type(expected) is bool, 'unknown private assignment')
                if intervals:
                    require(expected and row['operations'][c] == 3*len(intervals)
                            and all(t[0] is not None and t[1] is not None for t in intervals),
                            'registration disagrees with actual execution')
                    labels[c] = 1
                elif complete:
                    require(not expected and row['operations'][c] == 0, 'assigned work missing from complete truth')
                    labels[c] = 0
                else:
                    labels[c] = None
            result[key + '/' + sid] = labels
    return result


def score(root, prediction_path, prediction_sha, registration_sha, model_sha, policy_path, policy_sha):
    root = Path(root)
    saved, _ = _read(Path(prediction_path), prediction_sha)
    policy, _ = _read(Path(policy_path), policy_sha)
    reg, actual_reg, groups = _registration(root)
    require(actual_reg == registration_sha == saved['registration_sha256'] and
            policy_sha == saved['policy_sha256'] and model_sha == saved['model_sha256'] == policy['model_sha256'],
            'registration, policy or model pin mismatch')
    require(saved['run_id'] == reg['run_id'] != policy['development_run_id'] and
            saved['mode'] == 'causal_as_of_replay' and saved['profile'] == policy['profile'] == 'fd2-continuous-v1',
            'unexpected inference mode, profile, or run')
    public, pub = read_partition(root, 'TEST')
    require({k:d['source'] for k,d in pub['files'].items()} == saved['source_sha256_by_group']
            and len(public) == len(saved['predictions'])
            and {r['tick_id'] for r in public} == set(saved['predictions']), 'sealed source inventory differs')
    # This is the first point at which the scorer may read any private TEST data.
    labeled, provenance = read_partition(root, 'TEST', with_truth=True)
    require(all(v['manifest'] == pub['files'][k]['manifest'] and v['source'] == pub['files'][k]['source']
                for k,v in provenance['files'].items()), 'group manifest or source changed while scoring')
    session_truth = certified_sessions(root, groups, reg, provenance)
    metrics = score_stream(labeled, saved['predictions'], session_truth, policy)
    return dict(metrics, profile=saved['profile'], inference_mode=saved['mode'], run_id=reg['run_id'],
                groups=len(provenance['files']), predictions_sha256=prediction_sha, registration_sha256=registration_sha,
                policy_sha256=policy_sha, model_sha256=model_sha, scorer_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
                interpretation='Session presence means the ordinary registered task executed. Unknown tick truth is retained. Attack-context errors were not measured.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('predictions', type=Path)
    parser.add_argument('policy', type=Path)
    for field in ('prediction', 'registration', 'model', 'policy'):
        parser.add_argument('--'+field+'-sha', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = score(args.root, args.predictions, args.prediction_sha, args.registration_sha,
                   args.model_sha, args.policy, args.policy_sha)
    with args.output.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write('\n')
    print(json.dumps({k:result[k] for k in ('groups','sessions','registered_ticks','issued_tick_code_decisions')}))
