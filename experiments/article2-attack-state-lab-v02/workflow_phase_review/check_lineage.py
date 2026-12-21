"""Exhaustive synthetic checks of one operation's identity under reordered snapshots.

Run from the experiment root with python -B -m workflow_phase_review.check_lineage.
Counts are cases of the observation contract, not independently labelled incidents.
Only the observer under test is imported. The reference checks whole histories
directly, without using the observer's state, validity flags or update rules.
"""
import json
from itertools import permutations, product
from typing import NamedTuple

from .task_replay import TaskPhaseObserver


QUEUE = 'task_queue_snapshot'
NATIVE = 'task_active_operation_snapshot'
INCIDENT = 'incident_exclusive_task'
INVENTORY = 'mechanism_inventory_complete'
KEY = ('host', 'session', 'epoch', 'resource', 'clock', 'task')
OWNER = dict(binding=list(KEY[:5]), task_id=KEY[5])
TARGETS = {
    'q3': ('directory', 'post_compromise_inventory_scope'),
    'q5': ('file', 'collection_object_in_goal_registry'),
}
OPEN = ['q1', 'q2', 'q3', 'q4', 'q5']


class Sample(NamedTuple):
    complete: bool
    resource: str | None
    admitted: int | None = None
    remaining: int | None = None


def histories(case, target):
    other = 'file' if target == 'directory' else 'directory'
    if case == 'queue_depth':
        # 11 locally valid measurements, including a delayed first admission.
        alphabet = [Sample(True, target, n, r) for n in (None, 3, 4)
                    for r in range(1, 5) if n is None or n >= r]
        yield from product(alphabet, repeat=3)
        return
    items = [(None,), (target,), (other,)] if case == 'native_mixed' else [
        (None,), (target, 3, 2), (target, None, 4), (target, None, 1),
        (target, 4, 2), (other, 3, 2)]
    alphabet = [Sample(complete, *item) for complete in (False, True) for item in items]
    for history in product(alphabet, repeat=3):
        if not all(s.complete for s in history):
            yield history


def reference(seq, channel, phase):
    """Source-time order. Only a complete absence can break continuity."""
    seen = [i for i, s in enumerate(seq) if s.resource is not None]
    conflict = len({seq[i].resource for i in seen}) > 1
    if seen:
        conflict |= any(s.complete and s.resource is None for s in seq[seen[0]:seen[-1]])
    if channel == QUEUE and seen:
        allowed = {seq[i].admitted for i in seen if seq[i].admitted is not None}
        remaining = [seq[i].remaining for i in seen]
        conflict |= len(allowed) > 1 or any(n < max(remaining) for n in allowed)
        conflict |= remaining != sorted(remaining, reverse=True)
    if conflict:
        return 'conflicting_census', OPEN
    latest = seq[-1]
    if not latest.complete:
        return 'incomplete_census', OPEN
    supported = latest.resource == TARGETS[phase][0] and (channel == NATIVE or latest.admitted == 3)
    return 'complete_census', [phase] if supported else OPEN


def observer(channel, phase):
    mechanism = TARGETS[phase][1]
    sources = {
        'context': dict(kinds=[INCIDENT, mechanism, INVENTORY], max_age_ns=100),
        'work': dict(kinds=[channel], max_age_ns=100),
    }
    if channel == NATIVE:
        sources['work']['operation_code_map'] = {'directory': 'A', 'file': 'B'}
    instance = TaskPhaseObserver(KEY, sources, measured_work=True)
    for stamp, (kind, extra) in enumerate(((INCIDENT, {}), (mechanism, dict(operation_id='op')),
                                           (INVENTORY, dict(member_ids=['target']))), 1):
        ref = ('incident', 'target', 'list')[stamp - 1]
        body = dict(OWNER, source_id='context', kind=kind, asof_ns=stamp, **extra)
        instance.receive(ref, 'context', body, stamp)
    return instance


def snapshot(channel, stamp, sample):
    items = []
    if sample.resource is not None:
        if channel == NATIVE:
            items.append(dict(operation_id='op', operation_type=sample.resource))
        else:
            items.append(dict(operation_id='op', resource_kind=sample.resource,
                              admitted_units=sample.admitted, remaining_units=sample.remaining))
    return dict(OWNER, source_id='work', kind=channel, asof_ns=stamp, complete=sample.complete, items=items)


def run_case(case, phase):
    channel = NATIVE if case == 'native_mixed' else QUEUE
    counts = dict(histories=0, orders=0, reference_conflicts=0, missed_conflicts=0,
                  spurious_conflicts=0, singletons_on_conflict=0, status_mismatches=0,
                  phase_set_mismatches=0, mismatched_orders=0)
    example = None
    for seq in histories(case, TARGETS[phase][0]):
        counts['histories'] += 1
        expected, phases = reference(seq, channel, phase)
        conflict = expected == 'conflicting_census'
        observations = [snapshot(channel, 5 + i, s) for i, s in enumerate(seq)]
        for order in permutations(range(3)):
            instance = observer(channel, phase)
            for arrived, index in enumerate(order, 10):
                instance.receive(str(index), 'work', observations[index], arrived)
            row = instance.decide(20)
            status, received = row['queue_status'], row['phases']
            detected = status == 'conflicting_census'
            counts['orders'] += 1
            counts['reference_conflicts'] += conflict
            counts['missed_conflicts'] += conflict and not detected
            counts['spurious_conflicts'] += detected and not conflict
            counts['singletons_on_conflict'] += conflict and len(received) == 1
            counts['status_mismatches'] += expected != status
            counts['phase_set_mismatches'] += phases != received
            if expected != status or phases != received:
                counts['mismatched_orders'] += 1
                if example is None:
                    example = dict(history=[s._asdict() for s in seq], delivery_order=order,
                                   expected_status=expected, observed_status=status,
                                   expected_phases=phases, observed_phases=received)
    return dict(**counts, first_mismatch=example)


def check():
    cases = {case: {phase: run_case(case, phase) for phase in TARGETS}
             for case in ('queue_depth', 'queue_mixed', 'native_mixed')}
    totals = {key: sum(row[key] for group in cases.values() for row in group.values())
              for key in cases['queue_depth']['q3'] if key != 'first_mismatch'}
    return dict(profile='Lab02-synthetic-operation-lineage/1', source_times_ns=[5, 6, 7],
                receipt_times_ns=[10, 11, 12], decision_ns=20, cases=cases, totals=totals)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2, sort_keys=True))
