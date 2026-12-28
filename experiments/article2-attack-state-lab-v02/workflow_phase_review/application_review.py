"""Blind owner-side audit of the actual use of combined decisions after /10."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import replace
import json
from pathlib import Path
import sys

from . import autonomy_review as base, external_gate, primary_records, task_assignment
from .evaluate import (PHASES, anchored, binding, load_archive, natural, parse,
                       pinned, require, roster_index)
from .primary_records import normalize
from .receipt_work import _batches, _lost_endpoint, receipt_work_report
from .application_episodes import episode_report, matches_operation
from .task_changes import continuous_labels
from .task_receiver import decision_digest
from .task_lineage import ANCHORS, AUDIT, CHANNELS, DISPATCH, ORDERS
from .task_replay import COMPLETION, QUEUE, TaskPhaseObserver, TaskWorkSnapshots, read_observation
from .task_secondary import RETURN_FIELDS, SECONDARY_INPUTS, SECONDARY_RESULTS
from .task_service import (CALL_FRAMES, REQUEST, RESOURCE, RESULT, SERVICE, ServiceFrames,
                           invocation_conflicts, return_conflicts)
from .task_stream import WORK_VERSION, decisions
from .task_support import support_blocks

PLAN = 'Lab02-application-plan/1'
REVIEW = 'Lab02-application-review/1'
LINK = 'Lab02-application-link/1'
USE = 'Lab02-consumer-record/1'
WINDOW = 'Lab02-operation-lifetime/1'
COMMON = {'profile', 'source_id', 'record_id', 'binding', 'task_id', 'clock_domain',
          'operation_id', 'operation_version'}
COUNTS = ('ticks', 'missing_predictions', 'missing_receipts', 'missing_consumer_records',
          'missing_operation_windows', 'not_used', 'used', 'ambiguous_used', 'unsupported_used',
          'late', 'deadline_elapsed', 'interval_ended', 'next_tick', 'decision_expired',
          'operation_ended', 'version_changed', 'inactive_at_tick', 'wrong_operation',
          'prediction_exclusions', 'used_exclusions', 'timely_exclusions', 'timely_correct')


def _task(row):
    return binding(row, task_bound=True)


def _slot(row):
    return _task(row), row['tick_ns']


def _activity(body):
    """Yield token, version, time and whether that instant proves activity.

    Queue entries bind only by token within their task. A cumulative service
    snapshot or a later store audit can bound the start but not the end.
    """
    kind = body['kind']
    if kind == QUEUE:
        for item in body['items']:
            yield item['operation_id'], None, body['asof_ns'], True
    elif kind == task_assignment.EXECUTION:
        yield body['operation_id'], body['operation_version'], body['asof_ns'], True
    elif kind in (RETURN_FIELDS, SECONDARY_RESULTS, AUDIT):
        field = {RETURN_FIELDS:'returned_ns', SECONDARY_RESULTS:'used_ns', AUDIT:'observed_ns'}[kind]
        for item in body['items']:
            yield body['operation_id'], body['operation_version'], item[field], kind != AUDIT
    elif kind in (REQUEST, RESULT) and body['items']:
        yield body['operation_id'], body['operation_version'], body['asof_ns'], False


def _timelines(root, truth, grids):
    """Use all sealed facts, including those received after the decision."""
    events = defaultdict(list)
    completed = {}
    earliest, latest, tokens = {}, {}, {}
    for ref, entry in truth['online_evidence'].items():
        body = base._read(root, entry['observation_file'], entry['observation_sha256'])
        key = _task(body)
        if body['kind'] == COMPLETION:
            stamp = body['asof_ns']
            completed[key] = min(completed.get(key, stamp), stamp)
        if body['kind'] == task_assignment.OPERATION:
            reg = task_assignment.Registration.parse(body)
            events[key].append((body['asof_ns'], reg.version, reg.token, reg.context, ref))
        for token, version, stamp, active in _activity(body):
            slot = key, token
            require(natural(stamp), 'invalid activity time')
            earliest[slot] = min(earliest.get(slot, stamp), stamp)
            if active:
                latest[slot] = max(latest.get(slot, stamp), stamp)
            if body['kind'] != QUEUE:
                require(natural(version) and version > 0, 'invalid activity version')
                require(tokens.setdefault((key, version), token) == token, 'conflicting activity token')
    timeline, versions = {}, {}
    for key, grid in grids.items():
        ordered = sorted(events[key])
        starts = [item[0] for item in ordered]
        require(len(starts) == len(set(starts)), 'duplicate registration time')
        require(len({item[2] for item in ordered}) == len(ordered), 'reused operation token')
        for i, (start, version, token, context, ref) in enumerate(ordered):
            require(version == i + 1, 'operation version gap')
            require(tokens.pop((key, version), token) == token, 'activity for a different operation')
            # The observation horizon limits scoring, not the physical lifetime.
            stop = completed.get(key)
            if i+1 < len(starts):
                stop = min(stop, starts[i+1]) if stop is not None else starts[i+1]
            limit = min(grid[3], stop) if stop is not None else grid[3]
            versions[key, version] = dict(start=start, end=limit, token=token,
                                          stop=stop, earliest=earliest.get((key, token)),
                                          latest=latest.get((key, token)),
                                          context=context, ref=ref)
        timeline[key] = starts
    require(not tokens, 'activity for an unregistered version')
    return timeline, versions


def _sources(root, review, truth, policy, owner, primary, membership, plan):
    excluded, fingerprints = base._origins(root, truth, policy, owner, primary, membership)
    excluded.update(normalize(review[k]) for k in ('authority', 'source_id'))
    for row in review['assertions']:
        raw = pinned(anchored(root, row['file']), row['sha256'])
        excluded.add(normalize(parse(raw)['source_id']))
        fingerprints.update(primary_records._content_digests(raw))
    ids = {normalize(plan[k]) for k in ('consumer_source_id', 'lifetime_source_id')}
    require(len(ids) == 2 and ids.isdisjoint(excluded), 'overlapping application sources')
    return fingerprints


def _records(root, plan, index, versions, predictions, receipts, fingerprints):
    """The consumer records a use or explicit non-use, never merely a receipt."""
    require(isinstance(index, list), 'expected a list of primary references')
    uses, windows, seen = {}, {}, set()
    for entry in index:
        require(isinstance(entry, dict) and set(entry) == {'file', 'sha256'}
                and external_gate.digest(entry['sha256']), 'invalid application reference')
        raw = pinned(anchored(root, entry['file']), entry['sha256'])
        require(fingerprints.isdisjoint(primary_records._content_digests(raw)),
                'application evidence reused in another channel')
        row = parse(raw)
        key = _task(row)
        version = row['operation_version']
        require(natural(version) and (key, version) in versions
                and row['operation_id'] == versions[key, version]['token']
                and row['clock_domain'] == key[4], 'unknown operation or clock')
        rid = normalize(row['source_id']), normalize(row['record_id'])
        require(rid not in seen, 'reused primary record')
        seen.add(rid)
        if row['profile'] == WINDOW:
            start, end = row['start_ns'], row['end_ns']
            require(set(row) == COMMON | {'start_ns', 'end_ns'}
                    and row['source_id'] == plan['lifetime_source_id']
                    and natural(start) and natural(end)
                    and versions[key, version]['start'] <= start < end
                    and (key, version) not in windows, 'invalid or repeated operation interval')
            op = versions[key, version]
            require(op['stop'] is None or end <= op['stop'], 'operation exceeds serial lifetime')
            require((op['earliest'] is None or start <= op['earliest'])
                    and (op['latest'] is None or op['latest'] < end),
                    'operation interval contradicts observed activity')
            windows[key, version] = start, end
            continue
        slot = _slot(row)
        require(row['profile'] == USE and set(row) == COMMON | {
                    'tick_ns', 'received_ns', 'consumer_ns', 'decision_sha256', 'phases', 'outcome'}
                and row['source_id'] == plan['consumer_source_id']
                and natural(row['tick_ns']) and slot in predictions and slot in receipts
                and slot not in uses, 'duplicate or unbound application')
        decision, receipt = predictions[slot], receipts[slot]
        require(row['decision_sha256'] == receipt['decision_sha256'] == decision_digest(decision)
                and row['phases'] == decision['phases'] == receipt['observed_phase_sets']['combined']
                and row['outcome'] in ('used', 'not_used')
                and natural(row['received_ns']) and natural(row['consumer_ns'])
                and decision['issued_ns'] <= row['received_ns'] == receipt['received_ns']
                < row['consumer_ns'], 'different decision, receipt or acausal use')
        uses[slot] = row
    return uses, windows


def _check_extensions(events, sources, cutoffs, predictions):
    """Re-establish the same singleton after new work, never promote a past decision.

    Two individually valid service calls may support different mechanisms.
    A new page can also change the mechanism within a single file call. A
    complete contemporaneous cut must explain the extension by time of use.
    """
    for key, times in cutoffs.items():
        observer = TaskPhaseObserver(key, sources, measured_work=True)
        batches = _batches(events[key], times)
        for view in decisions(observer, sources, batches, measured=True):
            renewed = dict(view, type='decision', observer_profile=WORK_VERSION)
            for slot in times[view['tick_ns']]:
                row = predictions[slot]
                if (renewed['phases'] != row['phases']
                        or renewed.get('operation_binding') != row.get('operation_binding')
                        or support_blocks(renewed)):
                    yield slot


def _lost_support(root, inputs, observations, predictions, uses, timeline, versions, *,
                  at_receipt=False):
    """Recheck evidence strictly before application or, separately, receipt.

    /10 already verified ownership across tasks and the original predictions.
    Each version keeps its own history. A late withdrawal for version one
    cannot be applied to version two, or erased by a later positive repeat.
    """
    checks = defaultdict(lambda: defaultdict(list))
    for slot, record in uses.items():
        row = predictions[slot]
        now = record['received_ns' if at_receipt else 'consumer_ns']
        if ((at_receipt or record['outcome'] == 'used') and not support_blocks(row)
                and natural(row.get('valid_until_ns')) and now < row['valid_until_ns']):
            claim = row['operation_binding']
            identity = slot[0], claim['operation_version'], claim['operation_id']
            checks[identity][now].append(slot)
    last = {identity: max(cutoffs) for identity, cutoffs in checks.items()}
    # Each coordinate is unique in the registered task. An inconsistent pair
    # can invalidate either operation, even if the other version is unknown.
    by_token = {(key,token): (key,version,token) for key,version,token in checks}
    by_version = {(key,version): (key,version,token) for key,version,token in checks}
    events = defaultdict(list)
    streams = defaultdict(list)
    extensions = defaultdict(lambda: defaultdict(list))
    task_end = defaultdict(int)
    for (key, _, _), until in last.items():
        task_end[key] = max(task_end[key], until)
    for ref in inputs['online_evidence']:
        entry = observations[ref]
        key, stamp = _task(entry), entry['available_ns']
        if stamp >= task_end[key]:
            continue
        body = base._read(root, entry['observation_file'], entry['observation_sha256'])
        event = dict(evidence_id=ref, source_id=entry['source_id'], body=body)
        streams[key].append((stamp, json.dumps(event, allow_nan=False)))
        if body['kind'] == QUEUE:
            # A complete empty census carries no token or version. Bind it
            # by the source time of this task, never by its arrival time.
            version = bisect_right(timeline[key], body['asof_ns'])
            if not version or body['asof_ns'] >= versions[key, version]['end']:
                continue
            targets = {by_version.get((key, version))}
        elif body['kind'] in CHANNELS | SECONDARY_INPUTS | SERVICE | {RESOURCE}:
            targets = {by_token.get((key, body['operation_id'])),
                       by_version.get((key, body['operation_version']))}
        else:
            continue
        targets = {identity for identity in targets if identity is not None and stamp < last[identity]}
        if targets:
            fact = read_observation(key, inputs['sources'], True, ref, entry['source_id'],
                                    body, stamp, measured_work=True)
            for identity in targets:
                events[identity].append((stamp, fact))

    lost = set()
    for identity, cutoffs in checks.items():
        # A ledger is shared. Only rows for the actual invocation in the
        # original decision can withdraw its support. The /10 gate already
        # established one dispatch root per version, before the first tick.
        first = min(slot for slots in cutoffs.values() for slot in slots)
        dispatch = predictions[first]['lineage_evidence'][DISPATCH]
        origin = next((f for _, f in events[identity] if f.evidence_id == dispatch), None)
        if (origin is None or origin.kind != DISPATCH or not origin.frame.complete
                or len(origin.frame.rows) != 1 or origin.available_ns >= first[1]):
            lost.update(slot for slots in cutoffs.values() for slot in slots)
            continue
        invocation = origin.frame.rows[0][0]
        history = ServiceFrames(with_files=True, secondary=True, linked=True)
        queue = TaskWorkSnapshots()
        key, version, token = identity
        start = predictions[first]['operation_binding']['asof_ns']
        binding_changed = False
        # A partial cut can establish a new call or page. Its later omission
        # cannot conceal it. Compare each use with its own original support.
        received = {}
        observed = defaultdict(set)
        for now, batch, _ in _batches(events[identity], cutoffs):
            for _, fact in batch:
                received[fact.evidence_id] = fact
                if fact.kind == QUEUE:
                    if fact.census.complete or fact.census.items:
                        queue.receive(fact)
                    continue
                if fact.work_token != token or fact.execution_version != version:
                    binding_changed = True
                    continue
                if fact.kind in (ORDERS, ANCHORS):
                    rows = tuple(r for r in fact.frame.rows if r[0] == invocation)
                    fact = replace(fact, frame=replace(fact.frame, rows=rows))
                if not fact.frame.complete and not fact.frame.rows:
                    continue
                if fact.kind in CALL_FRAMES:
                    observed[fact.kind].update(ref for ref, _ in fact.frame.rows)
                history.receive(fact)
            if (binding_changed or history.conflicts or version in history.uncertain_versions
                    or queue.conflict_ids or token in queue.retired):
                lost.update(cutoffs[now])
                continue
            # An active non-file call cannot own a file queue entry. A
            # returned page cannot still be queued at a later source time.
            cuts = history.registers.get((version, RETURN_FIELDS), {})
            returned = {k:v for rows, _, _ in cuts.values() for k,v in rows.items()}
            for slot in cutoffs[now]:
                row = predictions[slot]
                file_use = 'secondary_code' in row
                if (invocation_conflicts(queue, token, start, file_use=file_use)
                        or (file_use and return_conflicts(queue, token, start, returned))):
                    lost.add(slot)
                    continue
                evidence = row['service_evidence']
                if (any(ref not in received for ref in evidence.values())
                        or row['service_queue_id'] not in received):
                    lost.add(slot)
                    continue
                if _lost_endpoint(history, row):
                    lost.add(slot)
                    continue
                changed = any(ids - {ref for ref, _ in received[evidence[kind]].frame.rows}
                              for kind, ids in observed.items())
                if file_use:
                    prior, = received[row['service_queue_id']].census.items
                    changed |= token in queue.previous and queue.previous[token].remaining != prior[3]
                if changed or any(other != token for other in queue.previous):
                    extensions[key][now].append(slot)
    lost.update(_check_extensions(streams, inputs['sources'], extensions, predictions))
    return lost


def _outcome(slot, phase, stop, period, deadline, version, versions, predictions,
             receipts, uses, windows, *, lost_support=False):
    key, tick = slot
    cell = Counter(ticks=1)
    if (key, version) not in windows:
        cell['missing_operation_windows'] += 1
    if slot not in predictions:
        cell['missing_predictions'] += 1
        return cell
    row = predictions[slot]
    excluded = phase not in row['phases']
    cell['prediction_exclusions'] += excluded
    if slot not in receipts:
        cell['missing_receipts'] += 1
        return cell
    if slot not in uses:
        cell['missing_consumer_records'] += 1
        return cell
    record = uses[slot]
    if record['outcome'] != 'used':
        cell['not_used'] += 1
        return cell
    now = record['consumer_ns']
    cell['used'] += 1
    cell['used_exclusions'] += excluded
    cell['ambiguous_used'] += len(row['phases']) != 1
    cell['unsupported_used'] += lost_support or bool(support_blocks(row))
    op = versions[key, version]
    match = record['operation_version'] == version and matches_operation(row, version, op)
    cell['wrong_operation'] += not match
    expiry = row.get('valid_until_ns')
    late = dict(deadline_elapsed=now >= tick + deadline, interval_ended=now >= stop,
                next_tick=now >= tick + period, version_changed=now >= op['end'],
                decision_expired=natural(expiry) and now >= expiry)
    if (key, version) in windows:
        start, end = windows[key, version]
        cell['inactive_at_tick'] += not start <= tick < end
        late['operation_ended'] = now >= end
    cell.update(late)
    cell['late'] += any(late.values())
    if (match and not cell['missing_operation_windows'] and not cell['inactive_at_tick']
            and not cell['late'] and natural(expiry)):
        cell['timely_exclusions'] += excluded
        cell['timely_correct'] += row['phases'] == [phase] and not cell['unsupported_used']
    return cell


def _summary(cell):
    values = {k: cell[k] for k in COUNTS}
    values['prediction_exclusion_bounds'] = [cell['prediction_exclusions'],
                                             cell['prediction_exclusions'] + cell['missing_predictions']]
    return values


def _meets(cell):
    return (cell['ticks'] > 0 and 5 * cell['timely_correct'] >= 4 * cell['ticks']
            and 20 * (cell['prediction_exclusions'] + cell['missing_predictions']) <= cell['ticks'])


def _measure(grids, truth, timeline, versions, membership, predictions, receipts, uses, windows, deadline,
             *, lost_support=frozenset()):
    intervals = defaultdict(list)
    for row in truth['intervals']:
        intervals[_task(row)].append((row['start_ns'], row['end_ns'], row['context'], row['phase'], False))
    all_ticks, first_ticks = defaultdict(Counter), defaultdict(Counter)
    groups, first_groups = defaultdict(Counter), defaultdict(Counter)
    total = Counter()
    seen = set()
    for key, (origin, period, count, _) in grids.items():
        starts = timeline[key]
        for begin, end, context, phase, _ in continuous_labels(sorted(intervals[key])):
            if phase is None or context == 'unknown':
                continue
            lo = max(1, (begin-origin + period-1) // period)
            hi = min(count, (end-origin-1) // period)
            for i in range(lo, hi+1):
                tick = origin + i*period
                version = bisect_right(starts, tick)
                require(version and (key, version) in versions, 'no registration at labelled tick')
                counts = _outcome((key, tick), phase, end, period, deadline, version, versions,
                                  predictions, receipts, uses, windows, lost_support=(key, tick) in lost_support)
                total.update(counts)
                all_ticks[phase].update(counts)
                groups[membership[key], phase].update(counts)
                if (key, version, phase) not in seen:
                    seen.add((key, version, phase))
                    first_ticks[phase].update(counts)
                    first_groups[membership[key], phase].update(counts)
    unlabelled = sum(grid[2] for grid in grids.values()) - total['ticks']
    missing = any(total[k] for k in ('missing_predictions', 'missing_receipts',
                                      'missing_consumer_records', 'missing_operation_windows'))
    output = dict(all=_summary(total), without_joint_label=unlabelled,
                  per_phase={p: _summary(all_ticks[p]) for p in PHASES},
                  first_tick_per_operation_phase={p: _summary(first_ticks[p]) for p in PHASES},
                  group_phase_cells=len(groups),
                  failed_group_phase_cells=sum(not _meets(groups[k]) or not _meets(first_groups[k])
                                               for k in groups))
    complete = not missing and not unlabelled and all(all_ticks[p]['ticks'] for p in PHASES)
    meets = (all(_meets(all_ticks[p]) and _meets(first_ticks[p]) for p in PHASES)
             and not output['failed_group_phase_cells'])
    return output, complete, meets


def check(root, method, seals, review_sha256, link_sha256,
          application_plan_sha256, application_sha256, application_link_sha256):
    root = Path(root).resolve(strict=True)
    require(all(external_gate.digest(x) for x in
                (application_plan_sha256, application_sha256, application_link_sha256)),
            'required external application seals')
    previous = base.check(root, method, seals, review_sha256, link_sha256)
    result = dict(status='not_evaluable', scope='documented_consumer_use_only',
                  prior_status=previous['status'])
    if previous.get('autonomy_review') == 'ineligible_archive':
        return result
    link = base._read(root, 'application_link.json', application_link_sha256)
    require(link == dict(profile=LINK, archive=dict(zip(base.SEALS, seals)),
                         review_sha256=review_sha256, link_sha256=link_sha256,
                         application_plan_sha256=application_plan_sha256,
                         application_sha256=application_sha256), 'application bound to a different archive')
    plan = base._read(root, 'application_plan.json', application_plan_sha256)
    owner = base._read(root, 'cohort_attestation.json', seals[2])
    # The receiver and prediction journals may be sealed in either order.
    # Register the sources before either seal. Both must precede the index
    # that records their digests.
    first_seal = min(owner['predictions_fixed_utc_ns'], owner['receiver_fixed_utc_ns'])
    last_seal = max(owner['predictions_fixed_utc_ns'], owner['receiver_fixed_utc_ns'])
    require(set(plan) == {'profile', 'plan_sha256', 'consumer_source_id', 'lifetime_source_id',
                          'fixed_utc_ns'} and plan['profile'] == PLAN and plan['plan_sha256'] == seals[0]
            and natural(plan['fixed_utc_ns']) and owner['plan_fixed_utc_ns'] <= plan['fixed_utc_ns']
            < first_seal, 'sources must be registered before prediction and receiver seals')
    index = base._read(root, 'application_review.json', application_sha256)
    require(set(index) == {'profile', 'application_plan_sha256', 'predictions_sha256',
                           'receiver_sha256', 'fixed_utc_ns', 'records'}
            and index['profile'] == REVIEW and index['application_plan_sha256'] == application_plan_sha256
            and index['predictions_sha256'] == seals[3] and index['receiver_sha256'] == seals[4]
            and natural(index['fixed_utc_ns']) and last_seal < index['fixed_utc_ns']
            < owner['truth_unsealed_utc_ns'], 'application index must be sealed blind')
    _, roster, rows, truth, timing = load_archive(root, seals[1], verify_document_index=True)
    require(timing == 'live', 'expected live predictions')
    grids = roster_index(roster, task_bound=True)
    external = base._read(root, 'external_plan.json', seals[0])
    policy = base._read(root, 'delivery_policy.json', external['policy_sha256'])
    membership = {_task(row): row['group_id'] for row in policy['groups']}
    predictions = {_slot(row): row for row in rows}
    receiver = base._read(root, 'receiver.json', seals[4])
    receipts = {_slot(row): row for row in receiver['receipts']}
    fingerprints = _sources(root, base._read(root, 'autonomy_review.json', review_sha256),
                            truth, policy, owner, base._read(root, 'primary_records.json', seals[5]),
                            membership, plan)
    timeline, versions = _timelines(root, truth, grids)
    uses, windows = _records(root, plan, index['records'], versions, predictions, receipts, fingerprints)
    inputs = base._read(root, 'observations.json', owner['observations_sha256'])
    lost = _lost_support(root, inputs, truth['online_evidence'], predictions, uses, timeline, versions)
    summary, complete, meets = _measure(grids, truth, timeline, versions, membership, predictions,
                                        receipts, uses, windows, policy['deadline_ns'], lost_support=lost)
    require(summary['all']['ticks'] == previous['cohort_coverage']['jointly_labelled_ticks'],
            'different application denominator')
    # The /10 owner report intentionally releases no task keys. Reconstruct
    # its private vetoes locally, in the original sealed observation order.
    events = {ref: truth['online_evidence'][ref] for ref in inputs['online_evidence']}
    withheld = _lost_support(root, inputs, events, predictions, receipts, timeline, versions,
                             at_receipt=True)
    receipt_work_report(root, grids, inputs['sources'], events, rows, receiver, policy, truth,
                        timing, check_service_conflicts=True, withheld=withheld)
    summary['first_correct'] = episode_report(
        grids, truth, timeline, versions, predictions, receipts, uses, windows,
        policy['deadline_ns'], external['max_transition_delay_ns'], withheld, lost)
    result['application'] = summary
    if complete and previous['status'] != 'not_evaluable':
        passed = meets and previous['status'] == 'observed_cohort_meets_criteria'
        result['status'] = 'observed_application_criteria_met' if passed else 'criteria_not_met'
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--method', required=True)
    names = (*base.SEALS, 'review', 'link', 'application-plan', 'application', 'application-link')
    for name in names:
        parser.add_argument('--' + name + '-sha256', required=True)
    args = parser.parse_args()
    try:
        pins = [getattr(args, name.replace('-', '_') + '_sha256') for name in names]
        output = check(args.folder, args.method, pins[:6], *pins[6:])
    except (ValueError, TypeError, KeyError, IndexError, OSError, AttributeError, OverflowError, RecursionError):
        print(json.dumps(dict(status='not_evaluable', invalid_submission=True)))
        sys.exit(2)
    print(json.dumps(output, indent=2, allow_nan=False))
