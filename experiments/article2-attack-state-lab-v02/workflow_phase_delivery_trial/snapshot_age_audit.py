"""Retrospective age-only threshold audit at actual use of a q5 estimate.

Run from the lab root with python -B -m workflow_phase_delivery_trial.snapshot_age_audit.
Use --json for all input digests, per-session pairs and threshold breakpoints.
"""
import argparse
from hashlib import sha256
import json

from .score import check, score
from .study import HERE, MS, PLAN


def threshold_curve(pairs):
    """All distinct outcomes of retaining a point when age <= a nonnegative threshold."""
    counts = {}
    for age_ns, active in pairs:
        check(age_ns >= 0, 'negative snapshot age')
        bucket = counts.setdefault(age_ns, [0, 0])
        bucket[0 if active else 1] += 1
    counts.setdefault(0, [0, 0])
    curve = []
    active_kept = ended_kept = 0
    for lower, (active, ended) in sorted(counts.items()):
        active_kept += active
        ended_kept += ended
        curve.append({'threshold_from_ns': lower, 'active_kept': active_kept,
                      'ended_kept': ended_kept})
    return curve


def pinned_record(folder, name, pins):
    raw = (folder/'measured'/name).read_bytes()
    check(sha256(raw).hexdigest() == pins[name], f'archive digest differs: {name}')
    return json.loads(raw)


def audit(folder=HERE):
    verified = score(folder)
    original = (folder/'result.json').read_bytes()
    check(verified == json.loads(original), 'registered outcome differs from the original')
    check(verified['received_complete'] == verified['scheduled'], 'missing session or decision')
    planned_ns = PLAN['use_after_snapshot_ms'] * MS
    pins = verified['sha256']
    sessions = []
    for record in verified['by_session']:
        idx = record['index']
        pred_name, ref_name = f'pred-{idx:02}.json', f'ref-{idx:02}.json'
        pred = pinned_record(folder, pred_name, pins)
        ref = pinned_record(folder, ref_name, pins)
        clocks = pred['clocks']
        check(set(clocks) == {'caller','service','receiver'} and
              len({stamp['role_pid'] for stamp in clocks.values()}) == 3 and
              all('QueryPerformanceCounter' in stamp['implementation'] for stamp in clocks.values()),
              'expected separate client, service and receiver on Windows QPC')
        producer, receiver = pred['producer'], pred['receiver']
        row = producer['row']
        check(producer['binding'][-1] == 'same-host-Windows-QPC', 'unexpected clock domain')
        snapshot, tick = producer['snapshot'], row['tick_ns']
        delivery, use = receiver['delivery']['at'], receiver['use']['at']
        check(snapshot == row['snapshot_ns'] and snapshot + planned_ns <= use, 'unexpected use time')
        check(row['phases'] == ['q5'] and receiver['use']['loss']['phases'] == ['q5'],
              'cannot interpret age alone on a missing or previously withdrawn point')
        service, caller = ref['service'], ref['caller']
        check(service['begin'] <= use and caller['after_send'] <= use, 'use before task started')
        service_active = use < service['end']
        caller_active = use < caller['returned']
        sessions.append({
            'session': idx, 'pacing_ms': record['pacing_ms'],
            'source_sha256': {name: pins[name] for name in
                              (f'start-{idx:02}.json', pred_name, ref_name)},
            'snapshot_qpc_ns': snapshot, 'prediction_tick_qpc_ns': tick,
            'receive_qpc_ns': delivery, 'use_qpc_ns': use,
            'service_end_qpc_ns': service['end'], 'caller_return_qpc_ns': caller['returned'],
            'snapshot_age_at_use_ns': use - snapshot, 'use_minus_planned_use_ns': use - snapshot - planned_ns,
            'tick_to_use_ns': use - tick, 'service_active_at_use': service_active,
            'caller_active_at_use': caller_active,
            'registered_modes_at_use': record['use']['modes'],
        })

    def summary(group):
        primary = [(s['snapshot_age_at_use_ns'], s['service_active_at_use']) for s in group]
        curve = threshold_curve(primary)
        zero_stale = [p['active_kept'] for p in curve if p['ended_kept'] == 0]
        return {'sessions': len(group), 'active': sum(active for _, active in primary),
                'ended': sum(not active for _, active in primary),
                'max_active_kept_with_zero_ended_kept': max(zero_stale, default=None),
                'threshold_curve': curve}

    all_sessions = summary(sessions)
    by_pacing = {str(span): summary([s for s in sessions if s['pacing_ms'] == span])
                 for span in sorted(PLAN['service_duration_ms'])}
    caller_pairs = [(s['snapshot_age_at_use_ns'], s['caller_active_at_use']) for s in sessions]
    return {'scope': 'retrospective single global age threshold; no use of phase labels or new sessions',
            'rule': 'keep singleton if snapshot_age_at_use_ns <= threshold_ns',
            'threshold_intervals': 'each lower bound is inclusive up to the next bound; last is unbounded',
            'original_result_sha256': sha256(original).hexdigest(),
            'planned_snapshot_to_use_ns': planned_ns, 'service_reference': all_sessions,
            'caller_reference_curve': threshold_curve(caller_pairs),
            'same_truth_at_use': sum(s['service_active_at_use'] == s['caller_active_at_use']
                                     for s in sessions),
            'service_by_registered_pacing_ms': by_pacing, 'paired_sessions': sessions}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', action='store_true', help='include every measurement and threshold')
    args = parser.parse_args()
    result = audit()
    if args.json:
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        print('Pacing (ms) | active at use | ended at use | max active kept with 0 ended kept')
        groups = {'all': result['service_reference'], **result['service_by_registered_pacing_ms']}
        for label, group in groups.items():
            print(label, group['active'], group['ended'], group['max_active_kept_with_zero_ended_kept'],
                  sep=' | ')
