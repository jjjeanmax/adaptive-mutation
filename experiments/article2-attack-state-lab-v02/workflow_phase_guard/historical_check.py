"""Replay the 72 older recordings without assuming an independently known task purpose."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from workflow_phase_controlled.crosscheck import HERE as OLD, require, session
from .estimator import Guard, LOCAL_PROFILE


HERE = Path(__file__).resolve().parent
MECHANISM = {'index': 'surface', 'indicator': 'access', 'shelf': 'inventory',
             'mailbox': 'cross_zone', 'sample': 'readout'}
PERMITTED_CODE = {'q0': ('A', 'B'), 'q1': ('A',), 'q2': ('B',),
                  'q3': ('A',), 'q4': ('B',), 'q5': ('B',)}


def replay_arm(capture, caller, label, arm):
    meta = capture['metadata']
    rows = sorted((row['tick_ns'], received, row) for received, a, _, row
                  in capture['deliveries'] if a == arm)
    binding = rows[0][2]['binding']
    guard = Guard(*binding, meta['task'], max_age_ns=18_000_000, evidence_profile=LOCAL_PROFILE)
    pos = 0
    counts = Counter()
    observed_codes = set()
    last_post_singleton = None
    for tick, arrival, row in rows:
        while pos < len(capture['events']) and capture['events'][pos][0] < tick:
            ingress, (kind, data) = capture['events'][pos]
            pos += 1
            if kind == 'card':
                destination = data['destination']
                ticket = data['ticket']
                if arm == 'incorrect_record':
                    ticket = 'exercise'
                    destination = 'index' if destination == 'indicator' else 'indicator'
                guard.card(binding=binding, task_token=data['task'], ticket=ticket,
                           mechanisms=[MECHANISM[destination]], work_token=data['task'],
                           start_ns=data['start'], end_ns=data['expires'], available_ns=ingress)
            elif kind == 'snapshot':
                revision, source, items = data
                guard.snapshot(binding=binding, revision=revision, source_ns=source,
                               available_ns=ingress, items=items)
            else:
                raise ValueError('unexpected observation')
        outcome = guard.decide(tick)
        if tick >= caller['returned']:
            counts['after_return_ticks'] += 1
            counts['new_after_return_singletons'] += len(outcome['phases']) == 1
            if len(row['phases']) == 1:
                counts['original_after_return_singletons'] += 1
                last_post_singleton = arrival - caller['returned']
        elif tick >= caller['after_send']:
            counts['active_ticks'] += 1
            observed_codes.add(outcome['work_at_snapshot'])
            counts['new_singletons'] += len(outcome['phases']) == 1
            counts['new_exclusions'] += label not in outcome['phases']
            counts[f"new_set_size_{len(outcome['phases'])}"] += 1
            require(len(row['phases']) == 1, 'unexpected historical primary or incorrect-record result')
            old = row['phases'][0]
            counts['original_correct_singletons'] += old == label
            counts['original_wrong_singletons'] += old != label
            # This is the reviewer's illustrative veto, independent of the stricter new Guard.
            counts['old_singletons_passing_type_check'] += outcome['work_at_snapshot'] in PERMITTED_CODE[old]
    require(len(observed_codes) == 1 and observed_codes <= {'A','B'},
            'a single operation code was not observed on every active tick of this historical session')
    return counts, last_post_singleton, observed_codes.pop()


def audit():
    summary = json.loads((OLD/'result.json').read_bytes())
    reg = sha256((OLD/'registration.json').read_bytes()).hexdigest()
    totals = {}
    truth_by_code = {'A': Counter(), 'B': Counter()}
    for arm in ('registered', 'incorrect_record'):
        full = Counter()
        delays = []
        for index in range(summary['sessions_scheduled']):
            capture, ref, label, _ = session(index, summary, reg)
            counts, delay, code = replay_arm(capture, ref['caller'], label, arm)
            if arm == 'registered':
                truth_by_code[code][label] += 1
            full.update(counts)
            full['sessions'] += 1
            full['sessions_retaining_any_wrong_after_type_check'] += (
                arm == 'incorrect_record' and counts['old_singletons_passing_type_check'] > 0)
            if delay is not None:
                delays.append(delay)
        totals[arm] = {**full, 'sessions_with_post_return_singleton': len(delays),
                       'old_last_post_return_singleton_delay_median_ns': median(delays) if delays else None,
                       'old_last_post_return_singleton_delay_max_ns': max(delays, default=None)}
    # Each deterministic rule restricted to the two symbols must give the same answer
    # for every appearance of that symbol. Selecting its most frequent label is optimal
    # even with access to the completed test labels. This is a sample bound, not a model.
    code_only = {'sessions_by_code_and_actual_analogue': truth_by_code,
                 'best_possible_correct_sessions': sum(max(c.values()) for c in truth_by_code.values()),
                 'total_sessions': sum(c.total() for c in truth_by_code.values())}
    return {'mode': 'retrospective/no_independent_purpose_context', 'source_registration_sha256': reg,
            'one_fixed_singleton_per_operation_code': code_only,
            'guard_delivery_measured': False, 'independent_incident_phase_labels': 0, 'arms': totals}


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    result = audit()
    path = HERE/'historical_check.json'
    if args.save:
        with path.open('x', encoding='utf-8', newline='\n') as out:
            out.write(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n')
    require(json.loads(path.read_bytes()) == result, 'historical audit differs')
    print(json.dumps(result['arms'], sort_keys=True))
