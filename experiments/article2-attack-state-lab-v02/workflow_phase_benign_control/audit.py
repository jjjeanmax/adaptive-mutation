"""Reproduce the post-collection checks directly from the three observers' archived outputs."""
from argparse import ArgumentParser
from collections import Counter
import gzip
from hashlib import sha256
import json
from pathlib import Path
import random
from statistics import median

HERE = Path(__file__).resolve().parent
ARMS = ('registered', 'unavailable', 'wrong_scope')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def describe_ns(values):
    return {'min_ns': min(values), 'median_ns': median(values), 'max_ns': max(values)}


def audit():
    measured = HERE / 'measured'
    summary_bytes = (measured / 'result.json').read_bytes()
    summary = json.loads(summary_bytes)
    protocol = json.loads((HERE / 'protocol.json').read_bytes())
    sessions = protocol['size']['sessions']
    ticks = protocol['size']['ticks_per_arm_session']
    period = protocol['size']['interval_ms'] * 1_000_000
    expected_names = {f'g{i:02}.json.gz' for i in range(sessions)}
    require(set(summary['input_sha256']) == expected_names, 'unexpected summary roster')
    require({p.name for p in measured.iterdir()} == expected_names | {'result.json'},
            'unexpected files or failed attempts in measured directory')

    counts = Counter()
    sids, epochs, tokens, domains = set(), set(), set(), set()
    capture_times, guards, lower_delays, upper_delays = [], [], [], []
    for name in sorted(expected_names):
        compressed = (measured / name).read_bytes()
        require(sha256(compressed).hexdigest() == summary['input_sha256'][name], 'archive digest mismatch')
        session = json.loads(gzip.decompress(compressed))
        require(name == f"g{session['component']:02}.json.gz", 'mismatched component')
        sids.add(session['sid'])
        epochs.add(session['epoch'])
        tokens.add(session['client']['task']['request_token'])
        clocks = session['clock_attestations']
        require(len(clocks) == 3 and {c['role'] for c in clocks} == {'caller','service','receiver'},
                'unexpected clock roles')
        domains.update((c['boot_domain_sha256'], c['implementation'], c['nominal_resolution_s']) for c in clocks)
        wall_lo, wall_hi = session['utc_bracket']
        require(wall_lo < wall_hi, 'invalid capture bracket')
        capture_times.append((wall_lo, wall_hi, session['component']))

        admitted = session['admission_ns']
        # collect.py samples the shared dispatcher cutoff, then calls the observers, then reads again.
        # The following snapshot ingress bounds completion of all observer admissions from above.
        after_dispatch = min(ingress for _, _, ingress, _ in session['reads'] if ingress >= admitted)
        permit_end = session['permit']['end_ns']
        caller = session['client']
        service_start, service_end = session['service_interval']
        observed = set()
        eligible_arrivals = []
        for arrival, arm, issued, row in session['external']:
            tick = row['tick_ns']
            require(tick <= issued <= arrival and (arm, tick) not in observed, 'invalid or duplicate delivery')
            observed.add((arm, tick))
            counts['full_and_work_masked_comparisons'] += 1
            counts['equal_phase_sets'] += row['phases'] == row['context_only_phases']
            if arm != 'registered':
                continue
            singleton = row['phases'] == ['q0']
            active = caller['inner'] <= tick < caller['end']
            executing = service_start <= tick < service_end
            counts['ticks_in_known_call'] += active
            counts['ticks_in_service_execution'] += executing
            counts['ticks_inside_both'] += active and executing
            counts['ticks_inside_exactly_one'] += active != executing
            counts['scheduled_ticks_in_client_send_bracket'] += caller['lo'] <= tick < caller['inner']
            counts['singleton_q0_ticks_after_client_return'] += singleton and tick >= caller['end']
            counts['singleton_q0_ticks_with_both_work_points_zero'] += singleton and row['point'] == {'A': 0, 'B': 0}
            if admitted < tick < permit_end and active and singleton and arrival < caller['end']:
                eligible_arrivals.append(arrival)

        grid = {session['origin'] + n * period for n in range(1, ticks + 1)}
        require(observed == {(arm, t) for arm in ARMS for t in grid}, 'incomplete scheduled delivery')
        next_tick = min(t for t in grid if t > admitted)
        guards.append(next_tick - after_dispatch)
        if eligible_arrivals:
            first = min(eligible_arrivals)
            require(after_dispatch <= first, 'unbounded individual admission at first active q0 receipt')
            lower_delays.append(first - after_dispatch)
            upper_delays.append(first - admitted)

    capture_times.sort()
    order = [component for _, _, component in capture_times]
    required_order = list(range(sessions))
    random.Random(273601).shuffle(required_order)
    require(all(end <= after for (_, end, _), (after, _, _) in zip(capture_times, capture_times[1:])),
            'overlapping acquisition brackets')
    return {
        'version': 'lab02.local-authorized-task-control/postcapture-audit/1',
        'source_summary_sha256': sha256(summary_bytes).hexdigest(),
        'sessions': sessions,
        'distinct': {'sid': len(sids), 'epoch': len(epochs), 'task_token': len(tokens), 'clock_domain': len(domains)},
        'utc_bracket_order': order,
        'order_matches_registered_shuffle': order == required_order,
        'work_mask_comparison_all_arms': {k: counts[k] for k in ('full_and_work_masked_comparisons','equal_phase_sets')},
        'registered_arm_counts': {k:v for k,v in counts.items() if k not in ('full_and_work_masked_comparisons','equal_phase_sets')},
        'next_scheduled_tick_minus_first_snapshot_ingress_after_dispatch': describe_ns(guards),
        'first_active_q0_before_return': {
            'sessions_with_receipt': len(upper_delays),
            'external_receipt_minus_first_snapshot_ingress_after_dispatch_lower_bound': describe_ns(lower_delays) if lower_delays else None,
            'external_receipt_minus_shared_dispatcher_cutoff_upper_bound': describe_ns(upper_delays) if upper_delays else None,
        },
    }


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--print', action='store_true', dest='print_result', help='print fresh analysis as JSON')
    args = parser.parse_args()
    result = audit()
    if args.print_result:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        require(result == json.loads((HERE / 'audit.json').read_bytes()), 'stored technical audit differs')
        print('Post-collection audit reproduced.')
