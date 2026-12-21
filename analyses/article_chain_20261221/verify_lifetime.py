"""Compare observed duration ranges. No session or event joins across experiments."""
import argparse
from collections import Counter, defaultdict
from decimal import Decimal
import gzip
import json
import sys

from verify_service import HERE, PINS, archive, check_use, invalidated, measured, require

LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from workflow_phase_review.change_trial import receipt_check
from workflow_phase_review.lab03_bridge import consumer, diagnose_task


def span(values):
    require(len(values) > 0 and min(values) >= 0, 'missing or negative duration')
    return dict(n=len(values), min_ns=min(values), max_ns=max(values))


def simulated_recheck(cfg, ledger, received, method_counters):
    """Offline sensitivity only. Never carry the initial decision beyond its validity."""
    for delay_ms in (120, 130, 140):
        counts = method_counters[str(delay_ms)]
        for i, (row, ack, initial) in enumerate(received):
            if initial not in ('q3', 'q5'):
                continue
            counts['initial'] += 1
            at = ack['received_ns'] + delay_ms * 1_000_000
            original = diagnose_task(row, enrollment=cfg, receipt=ack, now_ns=at)
            require(original['diagnostic_states'] is None, 'old decision still accepted')
            # Stop at the next unscheduled grid point. A missing later task update
            # is not evidence that the earlier phase is still current.
            if at >= cfg['origin_ns'] + (cfg['tick_count'] + 1) * cfg['period_ns']:
                counts['past_grid'] += 1
                continue
            newest, receipt, _ = max(
                (r for r in received[i:] if r[1]['received_ns'] <= at), key=lambda r: r[0]['tick_ns'])
            check = diagnose_task(newest, enrollment=cfg, receipt=receipt, now_ns=at)
            selected = check['diagnostic_states']
            # Only the retrospective scorer reads execution intervals.
            phase = next((p for p, op in zip(('q0', 'q3', 'q5'), ledger, strict=True)
                          if op['start_ns'] <= at < op['end_ns']), None)
            if phase is None:
                counts['outside_task'] += 1
                counts['still_passed_after_end'] += selected is not None
                continue
            counts['in_task'] += 1
            counts['old_label_changed'] += initial != phase
            if selected is None:
                counts['no_current'] += 1
            elif selected != [phase]:
                counts['wrong_current'] += 1
            else:
                counts['right_changed' if phase != initial else 'right_unchanged'] += 1


def phase_times(trial):
    receipt_check.recount(trial)
    counters, remainder, active = Counter(), [], []
    recheck = defaultdict(lambda: defaultdict(Counter))
    by_state = Counter()
    for raw in (receipt_check.HERE / trial / 'raw.jsonl').read_bytes().splitlines():
        task = json.loads(raw)
        for method, capture in task.get('captures', {'queue': task}).items():
            files = capture['files']
            cfg = json.loads(files['config.json'])
            rows = files['output/predictions.jsonl'].splitlines()
            acknowledgments = json.loads(files['output/receiver.json'])['receipts']
            received = []
            for line, ack in zip(rows, acknowledgments, strict=True):
                row = json.loads(line)
                now = ack['received_ns']
                counters['received'] += 1
                report = diagnose_task(row, enrollment=cfg, receipt=ack, now_ns=now)
                require(report['distribution'] is None and not report['actions_executed']
                        and not report['automatic_defender_action_authorized'], 'unexpected actuation')
                states = report['diagnostic_states']
                received.append((row, ack, states[0] if states else None))
                if states is None:
                    counters['no_singleton_transferred'] += 1
                    continue
                phase, = states
                by_state[phase] += 1
                deadline = min(row['valid_until_ns'], row['tick_ns'] + cfg['period_ns'])
                require(deadline > now, 'expired estimate transferred')
                remainder.append(deadline - now)
                expired = diagnose_task(row, enrollment=cfg, receipt=ack, now_ns=deadline)
                require('expired_or_unverified_lifetime' in expired['blocking']
                        and expired['diagnostic_states'] is None, 'continued beyond validity')
                counters['expired_on_boundary'] += 1
                resource = cfg['binding'][3]
                predicate = consumer.hypotheses_v3.activity(states, {'targets': [resource]})
                examples = [dict(kind=k, used=False, resource_id=resource) for k in ('acquire', 'use')]
                bits = tuple(predicate(h, examples) for h in examples)
                require(bits == {'q0': (False, False), 'q3': (True, False),
                                 'q5': (False, True)}[phase], 'phase vocabulary mismatch')
                if any(bits):
                    active.append(deadline - now)
            if task['assignment'] == 'exercise':
                simulated_recheck(cfg, task['ledger'], received, recheck[method])
    for curve in recheck.values():
        require(set(curve) == {'120', '130', '140'}, 'incomplete sensitivity curve')
        for counts in curve.values():
            for name in ('wrong_current', 'still_passed_after_end', 'no_current',
                         'outside_task', 'past_grid', 'right_changed', 'right_unchanged'):
                counts.setdefault(name, 0)
            require(counts['initial'] == counts['in_task'] + counts['past_grid'] + counts['outside_task'],
                    'missing observations at recheck')
            require(counts['in_task'] == counts['right_changed'] + counts['right_unchanged']
                    + counts['wrong_current'] + counts['no_current'], 'unscored current responses')
            require(counts['right_changed'] <= counts['old_label_changed'] <=
                    counts['in_task'] - counts['right_unchanged'], 'inconsistent changes')
    for delay in ('120', '130', '140'):
        require(sum(c[delay]['initial'] for c in recheck.values()) == len(active),
                'different singleton denominator across delays')
    return dict(**counters, states=by_state, remaining=span(remainder),
                remaining_q3_or_q5=span(active), grid_ns=50_000_000,
                retrospective_recheck_after_receipt_ms=recheck)


def service_times():
    selection, ready, validation, application = [], [], [], []
    with archive(PINS['article4']) as z:
        for cycle in (1, 2):
            for i in range(72):
                filename = f'data/cycle{cycle:02}/evaluation/episode-{i:03}.json.gz'
                row = json.loads(gzip.decompress(z.read(filename)), parse_float=Decimal)
                _, _, registered = measured(row)
                selection.append(row['decision_end_ns'] - row['decision_start_ns'])
                if row['action'] != 'a0':
                    ready.append(registered)
    by_protocol = {}
    with archive(PINS['article5']) as z:
        for i in range(144):
            row = json.loads(z.read(f'article5_primary_01/episode-{i:03}.json'))
            check_use(row)
            invalidated(row)
            ticket, result = row['prepared']['ticket'], row['receipt']
            require(ticket['decision_id'] == result['decision_id']
                    and ticket['prepared_ns'] == result['prepared_ns'], 'different ticket')
            duration = result['validated_ns'] - ticket['prepared_ns']
            validation.append(duration)
            by_protocol.setdefault(row['protocol'], []).append(duration)
            if result['applied_ns'] is not None:
                require(result['validated_ns'] <= result['applied_ns'], 'timing reversed')
                application.append(result['applied_ns'] - ticket['prepared_ns'])
    return dict(article4_decision=span(selection), article4_readiness_after_start=span(ready),
                article5_validation=span(validation), article5_application=span(application),
                article5_validation_by_protocol={k: span(v) for k, v in by_protocol.items()})


def summarize():
    phases = {name: phase_times(name) for name in receipt_check.PINS}
    totals = defaultdict(Counter)
    for trial in phases.values():
        for method in trial['retrospective_recheck_after_receipt_ms'].values():
            for delay, counts in method.items():
                totals[delay].update(counts)
    service = service_times()
    max_left = max(p['remaining_q3_or_q5']['max_ns'] for p in phases.values())
    return dict(scope='Offline diagnostics with original receipt times. Unpaired, separate service runs. '
                      'Durations include scheduled waits. No end-to-end execution, SLA or attack outcomes.',
                sources=dict(receipts=receipt_check.PINS, service=PINS), phase_runs=phases,
                service_runs=service, pooled_receipt_counts_by_delay_ms=totals,
                min_validation_minus_max_remaining_ns=service['article5_validation']['min_ns'] - max_left)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    actual = summarize()
    if args.verify:
        require(actual == json.loads((HERE / 'lifetime.json').read_bytes()), 'results changed')
        print('Verified receipt lifetimes and independent duration ranges.')
    else:
        print(json.dumps(actual, indent=2, sort_keys=True))
