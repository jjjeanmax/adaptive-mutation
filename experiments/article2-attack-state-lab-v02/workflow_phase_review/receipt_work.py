"""Passive work audit on a second timeline, separate from the /5 phase verdict.

The original receiver and observer share a clock. Arrival at the observer tells
us which facts could have been checked locally before receipt, not what a remote
consumer read, nor that an operation still ran at the instant of use.
"""
from collections import Counter, defaultdict, deque
import json

from workflow_queue_lineage.method import TARGET_DEPTH
from .delivery_endpoint import receiver_index
from .evaluate import anchored, binding, natural, parse, pinned
from .matched_controls import WORK_PHASES
from .relation import PHASE_REQUIREMENTS
from .task_assignment import EXECUTION, OPERATION
from .task_replay import (QUEUE, PairedWorkSnapshots, QueueCensus, TaskPhaseObserver,
                          read_observation)
from .task_secondary import SECONDARY_INPUTS, SECONDARY_REASON
from .task_stream import WORK_VERSION, decisions
from .task_support import support_blocks


DISAGREEMENTS = {'task_closed', 'operation_absent', 'operation_changed',
                 'conflicting_work', 'changed_support'}


def _origin(row, phase, facts):
    """Resolve the actual request in a reproduced decision. Never infer it from A/B alone."""
    tick = row['tick_ns']
    if row.get('phases') != [phase] or support_blocks(row) or not natural(row.get('valid_until_ns')):
        return None
    work = [facts.get(ref) for ref in row['work_evidence_ids']]
    context = [facts.get(ref) for ref in row['context_only_evidence_ids']]
    if any(item is None or item.available_ns >= tick for item in work + context):
        return None
    queues = [item for item in work if item.kind == QUEUE]
    if len(queues) != 1:
        return None
    queue = queues[0]
    if not (queue.census.complete and len(queue.census.items) == 1
            and row['snapshot_ns'] <= queue.start_ns < tick < row['valid_until_ns'] <= queue.end_ns):
        return None
    token, code, initial, remaining = queue.census.items[0]
    kind, expected = PHASE_REQUIREMENTS[phase]
    secondary = row.get('reason') == SECONDARY_REASON
    if secondary:
        expected = row['secondary_code']
        claim = row['operation_binding']
        registration = facts[claim['evidence_id']]
        execution = facts[row['execution_evidence_id']]
        # The new mode has a single service cut. The assignment and the
        # context may precede it but must still be valid for this decision.
        if not (remaining in (1, 2) and row['snapshot_ns'] == queue.start_ns == execution.start_ns
                and execution.kind == EXECUTION and execution.work_token == token
                and execution.execution_version == claim['operation_version']
                and registration.kind == OPERATION and registration.registration is not None
                and claim == dict(registration.registration.claim(
                    registration.start_ns, registration.evidence_id), status='verified')
                and all(item.end_ns >= row['valid_until_ns'] for item in context)):
            return None
    if initial != TARGET_DEPTH or code != expected:
        return None
    if secondary or row.get('reason') == 'paired_service_records':
        # Already replayed and checked by the external gate. Service proof
        # resides in the work arm, not an assigned mechanism in the context.
        if (row.get('service_queue_id') != queue.evidence_id or any(
                w.kind != kind or w.work_token != token or w.start_ns != queue.start_ns
                or w.execution_version != row['operation_binding']['operation_version']
                or w.end_ns < row['valid_until_ns'] or w.frame is None or not w.frame.complete
                for kind,ref in row['service_evidence'].items() for w in (facts[ref],))):
            return None
    elif not any(w.kind == kind and w.work_token == token and w.start_ns <= row['snapshot_ns']
                 and tick < w.end_ns for w in context):
        return None
    claim = row.get('operation_binding')
    if claim is not None and claim['operation_id'] != token:
        return None
    return token


def _batches(events, arrivals):
    pending = deque(sorted(events, key=lambda event: event[0]))
    for cutoff in sorted(arrivals):
        batch = []
        while pending and pending[0][0] < cutoff:
            batch.append(pending.popleft())
        yield cutoff, batch, None


def _at_receipt(observer, view, row, phase, token, facts=None):
    if observer.completion:
        return 'task_closed'
    if 'input_error' in view:
        return 'invalid_input'
    queue = observer.queue
    if isinstance(queue, PairedWorkSnapshots):
        queue = queue.views[QUEUE]
    if view['queue_status'] in ('work_views_disagree', 'conflicting_census'):
        return 'conflicting_work'
    if (view['queue_status'] != 'complete_census' or not isinstance(queue.census, QueueCensus)
            or not queue.census.complete or queue.end <= view['tick_ns']):
        return 'unverified_snapshot'
    items = queue.census.items
    if not items:
        return 'operation_absent'
    if all(item[0] != token for item in items):
        return 'operation_changed'
    if len(items) != 1 or len(queue.ids) != 1:
        return 'ambiguous_snapshot'
    _, code, depth, _ = items[0]
    secondary = row.get('reason') == SECONDARY_REASON
    expected = row['secondary_code'] if secondary else WORK_PHASES[phase]
    if code != expected or depth != TARGET_DEPTH:
        return 'unverified_snapshot'
    if queue.asof < row['tick_ns'] or view['snapshot_ns'] < row['tick_ns']:
        return 'no_post_tick_snapshot'
    if (view['phases'] != [phase] or view.get('operation_binding') != row.get('operation_binding')
            or not natural(view['valid_until_ns']) or view['valid_until_ns'] <= view['tick_ns']):
        return 'changed_support'
    if secondary or view.get('secondary_mode') is True:
        # Replay returns an observer view, not a wire decision. Validate the
        # renewed certificate on a copy without changing the original digest.
        renewed = dict(view, type='decision', observer_profile=WORK_VERSION)
        if (not secondary or facts is None or view.get('reason') != SECONDARY_REASON
                or view['snapshot_ns'] != queue.asof or view.get('service_queue_id') not in queue.ids
                or _origin(renewed, phase, facts) != token):
            return 'changed_support'
        # A fresh cut may extend the completed prefix, never replace it by
        # a different transaction with the same task, version and phase.
        for kind in SECONDARY_INPUTS:
            prior = facts[row['service_evidence'][kind]].frame.rows
            current = dict(facts[view['service_evidence'][kind]].frame.rows)
            if not prior or any(current.get(key) != value for key, value in prior):
                return 'changed_support'
    return 'renewed'


def receipt_work_report(folder, roster, sources, observations, records, receiver, policy, truth, timing):
    """Audit issued q3/q5 singletons after the external gate's sealed replay.

    The denominator is by prediction, never by label. The original observation
    capture ends strictly before the final scheduled tick, even if the last
    labelled interval or a delivery deadline extends longer.
    """
    rows = {(binding(row, task_bound=True), row['tick_ns']): row for row in records}
    arrivals = receiver_index(receiver, policy, rows, truth, timing, task_bound=True, strict_stream=True)
    events, facts, owners = defaultdict(list), defaultdict(dict), defaultdict(dict)
    for ref, receipt in observations.items():
        key = binding(receipt, task_bound=True)
        stamp = receipt['available_ns']
        body = parse(pinned(anchored(folder, receipt['observation_file']), receipt['observation_sha256']))
        event = dict(evidence_id=ref, source_id=receipt['source_id'], body=body)
        events[key].append((stamp, json.dumps(event, allow_nan=False)))
        try:
            fact = read_observation(key, sources, True, ref, receipt['source_id'], body, stamp, measured_work=True)
        except ValueError:
            # Keep malformed observations in the causal stream. They cannot
            # serve as proof of the originally selected operation.
            continue
        facts[key][ref] = fact
        tokens = [item[0] for item in fact.census.items] if fact.census else []
        if fact.work_token:
            tokens.append(fact.work_token)
        if fact.registration:
            tokens.append(fact.registration.token)
        for token in tokens:
            seen = owners[key[:3], token]
            seen[key] = min(stamp, seen.get(key, stamp))

    counts = {phase: Counter() for phase in WORK_PHASES}
    outcomes = {phase: Counter() for phase in WORK_PHASES}
    checks = defaultdict(dict)
    for (key, tick), row in rows.items():
        if len(row['phases']) != 1 or row['phases'][0] not in WORK_PHASES:
            continue
        phase = row['phases'][0]
        stats, reasons = counts[phase], outcomes[phase]
        stats['issued'] += 1
        received = arrivals.get((key, tick, 'combined'))
        stats['received'] += int(received is not None)
        token = _origin(row, phase, facts[key])
        stats['supported_at_tick'] += int(token is not None)
        origin, period, count, end = roster[key]
        if received is None:
            reasons['missing_receipt'] += 1
        elif token is None:
            reasons['unsupported_tick'] += 1
        elif (received > tick + policy['deadline_ns']
              or received >= min(tick + period, end, row['valid_until_ns'])):
            reasons['expired_delivery'] += 1
        elif received > origin + period * count:
            reasons['outside_capture'] += 1
        elif any(other != key and (other[4] != key[4] or stamp < received)
                 for other, stamp in owners[key[:3], token].items()):
            # Unknown ordering across clocks cannot demonstrate unique ownership.
            reasons['ambiguous_owner'] += 1
        else:
            # A timely receipt is strictly before the next tick, hence unique.
            checks[key][received] = (row, phase, token)

    for key, pending in checks.items():
        observer = TaskPhaseObserver(key, sources, measured_work=True)
        for view in decisions(observer, sources, _batches(events[key], pending), measured=True):
            row, phase, token = pending[view['tick_ns']]
            outcomes[phase][_at_receipt(observer, view, row, phase, token, facts[key])] += 1

    report = {}
    for phase, stats in counts.items():
        reasons = outcomes[phase]
        report[phase] = dict(issued=stats['issued'], received=stats['received'],
                             supported_at_tick=stats['supported_at_tick'], renewed_by_receipt=reasons['renewed'],
                             observed_disagreements=sum(reasons[k] for k in DISAGREEMENTS),
                             outcomes=dict(sorted(reasons.items())))
    return dict(per_phase=report, scope='observer_evidence_strictly_before_receiver_timestamp',
                automatic_defender_action_authorized=False, use_time_execution_verified=False)
