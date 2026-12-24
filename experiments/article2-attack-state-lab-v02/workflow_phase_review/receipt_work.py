"""Passive work audit on a second timeline, separate from the /5 phase verdict.

The original receiver and observer share a clock. Arrival at the observer tells
us which facts could have been checked locally before receipt, not what a remote
consumer read, nor that an operation still ran at the instant of use.
"""
from collections import Counter, defaultdict, deque
import json
from types import SimpleNamespace

from workflow_queue_lineage.method import TARGET_DEPTH
from .delivery_endpoint import receiver_index
from .evaluate import anchored, binding, natural, parse, pinned
from .matched_controls import WORK_PHASES
from .relation import PHASE_REQUIREMENTS, PHASES
from . import task_lineage as lineage
from .task_assignment import EXECUTION, OPERATION, unclassified_digest
from .task_replay import (QUEUE, PairedWorkSnapshots, QueueCensus, TaskPhaseObserver,
                          read_observation, source_alias)
from .task_secondary import (RETURN_FIELDS, SECONDARY_RESULTS, SECONDARY_INPUTS,
                             SECONDARY_REASON, mechanism)
from .task_service import (MAP, REQUEST, RESOURCE, RESULT, Frame, invocation_conflicts,
                           match, return_conflicts)
from .task_stream import WORK_VERSION, decisions
from .task_support import support_blocks


DISAGREEMENTS = {'task_closed', 'operation_absent', 'operation_changed',
                 'conflicting_work', 'changed_support'}
# A corrupt prefix or indeterminate owner prevents certification but is
# not a positive observation of changed work. Keep those counts distinct.
UNSUPPORTED = {'invalid_input', 'ambiguous_owner', 'ambiguous_root',
               'ambiguous_instance', 'unsupported_tick'}


def _linked_cut(row, facts, token):
    """Recheck the /8 assignment and outcome on a single task's sealed facts.

    read_observation validates the full key before indexing by task. Check
    the recorded task again when associating these facts with the decision.
    """
    try:
        key = binding(row, task_bound=True)
    except ValueError:
        return False
    claim = row['operation_binding']
    version = claim['operation_version']
    if claim['context_sha256'] != unclassified_digest(key, token, version):
        return False
    refs = {**row['lineage_evidence'], **row['service_evidence'],
            OPERATION:claim['evidence_id'], EXECUTION:row['execution_evidence_id'],
            QUEUE:row['service_queue_id']}
    frames = {}
    sources = set()
    for kind,ref in refs.items():
        event = facts.get(ref)
        if (event is None or event.kind != kind or event.evidence_id != ref
                or event.task_key != key or event.end_ns < row['valid_until_ns']
                or not event.start_ns <= event.available_ns < row['tick_ns']):
            return False
        sources.add(source_alias(event.source_id))
        if kind == OPERATION:
            continue
        if event.start_ns != row['service_cut_ns']:
            return False
        if kind == QUEUE:
            continue
        if event.work_token != token or event.execution_version != version:
            return False
        if kind != EXECUTION:
            if event.frame is None or not event.frame.complete:
                return False
            frames[kind] = event
    # Ordered q0 may use either kind of service. A non-file service has a
    # complete but empty queue and no secondary-use results to corroborate.
    expected = 'ordered' if row['phases'] == ['q0'] else 'linked'
    return (len(sources) == len(refs) and '' not in sources
            and lineage.resolve(frames, claim['asof_ns']) == expected
            and bool(frames[lineage.AUDIT].frame.rows) == ('secondary_code' in row)
            and lineage.corroborated(frames))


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
    if not (queue.census.complete
            and row['snapshot_ns'] <= queue.start_ns < tick < row['valid_until_ns'] <= queue.end_ns):
        return None
    if phase not in WORK_PHASES:
        # /10 alone opts into the four additional phases. Identify the
        # operation from its registration and independent execution edge.
        if not row.get('lineage_mode') or row['service_queue_id'] != queue.evidence_id:
            return None
        claim = row['operation_binding']
        token = claim['operation_id']
        registration = facts[claim['evidence_id']]
        if (registration.registration is None or claim != dict(registration.registration.claim(
                registration.start_ns, registration.evidence_id), status='verified')
                or not _linked_cut(row, facts, token)):
            return None
        items = queue.census.items
        if 'secondary_code' in row:
            if (len(items) != 1 or items[0][:3] != (token, row['secondary_code'], TARGET_DEPTH)
                    or items[0][3] not in (1, 2)):
                return None
        elif items:
            return None
        return token
    if len(queue.census.items) != 1:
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
    if row.get('lineage_mode') and not _linked_cut(row, facts, token):
        return None
    return token


def _batches(events, arrivals):
    pending = deque(sorted(events, key=lambda event: event[0]))
    for cutoff in sorted(arrivals):
        batch = []
        while pending and pending[0][0] < cutoff:
            batch.append(pending.popleft())
        yield cutoff, batch, None


def _lost_endpoint(state, row):
    """Test continuity from this decision's cut using only already consumed maps.

    An endpoint missing from a complete intervening map breaks the old
    attribution. A later restoration can support a new decision, not renew
    the old one. A partial map cannot prove absence, but can contradict the
    original internal/external status of a zone used by this call. A change
    in a destination's recorded history also matters without a queue refresh.
    """
    origin = row['service_cut_ns']
    version = row['operation_binding']['operation_version']
    original = state.observed.get(('cut', REQUEST, origin))
    boundary = state.observed.get(('cut', MAP, origin))
    history = state.observed.get(('cut', RESOURCE, origin))
    if any(entry is None or entry[0][0] != version for entry in (original, boundary, history)):
        return True
    calls = original[0][1].rows
    endpoints = {endpoint for _, details in calls for endpoint in details[:2]}
    destinations = {details[1] for _, details in calls}
    assets = {dst: data for dst, data in history[0][1].rows if dst in destinations}
    # task_service.match requires a single external flag per zone. Scope
    # continuity to the zones of this decision, not every zone in the map.
    initial = dict(boundary[0][1].rows)
    if not endpoints <= initial.keys():
        return True
    used_zones = dict(initial[endpoint] for endpoint in endpoints)
    for key, (value, _) in state.observed.items():
        if key[0] != 'cut' or key[1] not in (MAP, RESOURCE) or key[2] <= origin:
            continue
        v, frame = value
        if v != version:
            continue
        if key[1] == RESOURCE:
            # Compare against this decision, not against the latest frame.
            # Omissions and null dates on partial cuts are not withdrawals.
            update = dict(frame.rows)
            for dst, prior in assets.items():
                if frame.complete:
                    if update.get(dst) != prior:
                        return True
                elif dst in update and any(new is not None and new != old
                                           for new, old in zip(update[dst], prior)):
                    return True
            continue
        if frame.complete and not endpoints <= dict(frame.rows).keys():
            return True
        if any(zone in used_zones and used_zones[zone] != external
               for _, (zone, external) in frame.rows):
            return True
    return False


def _other_mechanism(state, row, phase):
    """Positive evidence can refute a singleton without renewing a census.

    Only consumed service records of the original execution are visible here.
    No label, future archive record or comparison with a different task.
    An ordered task can legitimately use more than one mechanism.
    """
    claim = row['operation_binding']
    version = claim['operation_version']
    origin = row['service_cut_ns']

    def frame(kind, stamp):
        stored = state.observed.get(('cut', kind, stamp))
        if stored and stored[0][0] == version:
            return dict(stored[0][1].rows)
        return {}

    def prefix(kind):
        cuts = state.registers.get((version, kind), {})
        return {k:v for rows,_,_ in cuts.values() for k,v in rows.items()}

    # Conflicting positive records of the same use also invalidate a routine
    # claim. An unpaired observation says nothing about agreement.
    results = prefix(SECONDARY_RESULTS)
    audit = prefix(lineage.AUDIT)
    common = results.keys() & audit.keys()
    if common:
        paired = {kind:SimpleNamespace(frame=Frame(False, tuple((k, rows[k]) for k in common)))
                  for kind, rows in ((lineage.AUDIT, audit), (SECONDARY_RESULTS, results))}
        if not lineage.corroborated(paired):
            return True
    # Endpoints and the channel of a particular invocation are immutable.
    # Their match does not require the topology, which can change.
    clients, services = {}, {}
    for key in state.observed:
        if key[:2] == ('cut', REQUEST):
            clients.update(frame(REQUEST, key[2]))
        elif key[:2] == ('cut', RESULT):
            services.update(frame(RESULT, key[2]))
    if any(clients[k][:3] != services[k][:3] for k in clients.keys() & services.keys()):
        return True
    pages = prefix(RETURN_FIELDS)
    keys = common & pages.keys()
    if any(tx in clients and clients[tx][3] != ('content',) for tx, _ in keys):
        return True
    # Never join a new call to an old zone map to infer a mechanism.
    for key in state.observed:
        if phase=='q0' or key[:2] != ('cut', REQUEST) or key[2] <= origin:
            continue
        stamp = key[2]
        calls, replies, zones = (frame(kind, stamp) for kind in (REQUEST, RESULT, MAP))
        for ref in calls.keys() & replies.keys():
            found = match({ref:calls[ref]}, {ref:replies[ref]}, zones)
            if found and found != [phase]:
                return True

    if phase not in WORK_PHASES and 'secondary_code' not in row:
        return False
    # A confirmed prefix can arrive across partial cuts. A later unmatched
    # use cannot erase a previous corroborated contradiction.
    calls = frame(REQUEST, origin)
    if len(calls) != 1:
        return False
    tx, (_, dst, _, _) = next(iter(calls.items()))
    asset = frame(RESOURCE, origin).get(dst)
    if not asset:
        return False
    # Check every contiguous, triply witnessed prefix. Missing rows, a
    # different invocation or an unsupported page count are not a conflict.
    for done in (1, 2):
        wanted = {(tx, i) for i in range(1, done+1)}
        if not wanted <= keys:
            break
        uses = mechanism({k:pages[k] for k in wanted}, {k:results[k] for k in wanted},
                         tx, claim['asof_ns'], done, *asset[1:])
        if not uses or (phase!='q0' and uses != [phase]):
            return True
    return False


def _at_receipt(observer, view, row, phase, token, facts=None, *, check_service_conflicts=False):
    if observer.completion:
        return 'task_closed'
    if 'input_error' in view:
        return 'invalid_input'
    queue = observer.queue
    if isinstance(queue, PairedWorkSnapshots):
        queue = queue.views[QUEUE]
    if view['queue_status'] in ('work_views_disagree', 'conflicting_census'):
        return 'conflicting_work'
    # The independent service channel can invalidate the original operation
    # even with no later queue sample. An incomplete refresh alone cannot.
    if check_service_conflicts and (view.get('service_status') == 'conflict'
            or view.get('reason') in ('conflicting_service_scope', 'conflicting_registration',
                                       'conflicting_execution', 'overlapping_execution')
            or view.get('lineage_status') == 'conflict'):
        return 'changed_support'
    file_use = phase in WORK_PHASES or 'secondary_code' in row
    if check_service_conflicts and row.get('lineage_mode'):
        # A later partial or empty census must not clear earlier proof of
        # retirement or a conflicting observation of this same token.
        if invocation_conflicts(queue,token,row['operation_binding']['asof_ns'],file_use=file_use):
            return 'changed_support'
        if _lost_endpoint(observer.services, row) or _other_mechanism(observer.services, row, phase):
            return 'changed_support'
        if file_use:
            # Only observations actually consumed before receipt are here.
            # Include positive page returns arriving after the original tick.
            # A later partial cut cannot erase them, even on the service side.
            claim = row['operation_binding']
            cuts = observer.services.registers.get((claim['operation_version'],RETURN_FIELDS),{})
            returned = {key:value for rows,_,_ in cuts.values() for key,value in rows.items()}
            if return_conflicts(queue,token,claim['asof_ns'],returned):
                return 'changed_support'
        if file_use and token in queue.retired:
            if queue.census.items and queue.census.complete:
                return 'operation_changed'
            return 'operation_absent'
    if (view['queue_status'] != 'complete_census' or not isinstance(queue.census, QueueCensus)
            or not queue.census.complete or queue.end <= view['tick_ns']):
        return 'unverified_snapshot'
    items = queue.census.items
    secondary = row.get('reason') == SECONDARY_REASON or phase not in WORK_PHASES
    if file_use:
        if not items:
            return 'operation_absent'
        if all(item[0] != token for item in items):
            return 'operation_changed'
        if len(items) != 1 or len(queue.ids) != 1:
            return 'ambiguous_snapshot'
        _, code, depth, _ = items[0]
        expected = row['secondary_code'] if secondary else WORK_PHASES[phase]
        if code != expected or depth != TARGET_DEPTH:
            return 'unverified_snapshot'
    elif items:
        return 'changed_support'
    if queue.asof < row['tick_ns'] or view['snapshot_ns'] < row['tick_ns']:
        return 'no_post_tick_snapshot'
    if check_service_conflicts and view.get('service_status') in ('incomplete', 'missing_joint_cut'):
        return 'unverified_snapshot'
    if (view['phases'] != [phase] or view.get('operation_binding') != row.get('operation_binding')
            or not natural(view['valid_until_ns']) or view['valid_until_ns'] <= view['tick_ns']):
        return 'changed_support'
    if secondary or view.get('secondary_mode') is True:
        # Replay returns an observer view, not a wire decision. Validate the
        # renewed certificate on a copy without changing the original digest.
        renewed = dict(view, type='decision', observer_profile=WORK_VERSION)
        if (not secondary or facts is None or view.get('reason') != row.get('reason')
                or view['snapshot_ns'] != queue.asof or view.get('service_queue_id') not in queue.ids
                or _origin(renewed, phase, facts) != token):
            return 'changed_support'
        # A fresh cut may extend the completed prefix, never replace it by
        # a different transaction with the same task, version and phase.
        prior_refs, current_refs = row['service_evidence'], view['service_evidence']
        kinds = SECONDARY_INPUTS
        if row.get('lineage_mode') or view.get('lineage_mode') or observer.services.linked:
            if (not row.get('lineage_mode') or not view.get('lineage_mode')
                    or not observer.services.linked or _origin(row,phase,facts) != token
                    or view['tick_ns'] >= row['valid_until_ns']
                    or binding(row,task_bound=True) != observer.key
                    or binding(view,task_bound=True) != observer.key):
                return 'changed_support'
            prior_refs = {**prior_refs, **row['lineage_evidence']}
            current_refs = {**current_refs, **view['lineage_evidence']}
            kinds = prior_refs.keys()
            # Compare the selected references with the observer's actual
            # renewed frames, including the independent database audit.
            if (any(observer.services.latest.get(k) != facts[ref] for k,ref in current_refs.items())
                    or facts[view['service_queue_id']].census != queue.census
                    or facts[view['execution_evidence_id']] != observer.serial.receipts.get(
                        view['operation_binding']['operation_version'])
                    or facts[view['operation_binding']['evidence_id']] != observer.register.latest):
                return 'changed_support'
        for kind in kinds:
            prior = facts[prior_refs[kind]]
            current = facts[current_refs[kind]]
            before, after = dict(prior.frame.rows), dict(current.frame.rows)
            if check_service_conflicts and kind in (MAP, RESOURCE):
                # /10 checks continuity of the original calls. A complete
                # inventory can also include endpoints outside those calls.
                # ServiceFrames already checks conflicting histories and
                # _lost_endpoint checks all interim maps of the used zones.
                calls = facts[prior_refs[REQUEST]].frame.rows
                needed = {call[1] for _, call in calls}
                if kind == MAP:
                    needed.update(call[0] for _, call in calls)
                before = {k:v for k,v in before.items() if k in needed}
            if (file_use and kind in SECONDARY_INPUTS and not before) or not before.items() <= after.items():
                return 'changed_support'
            if row.get('lineage_mode'):
                if prior.source_id != current.source_id:
                    return 'changed_support'
                # Previously absent parts of a complete prefix cannot be
                # inserted retrospectively, even if all observers now agree.
                if kind in SECONDARY_INPUTS | {lineage.AUDIT, lineage.ORDERS, lineage.ANCHORS}:
                    stamp = 1 if kind in (lineage.ORDERS, lineage.ANCHORS) else 0
                    if any(after[k][stamp] <= prior.start_ns for k in after.keys() - before.keys()):
                        return 'changed_support'
    return 'renewed'


def receipt_work_report(folder, roster, sources, observations, records, receiver, policy, truth, timing,
                        *, check_service_conflicts=False, withheld=None):
    """Audit issued q3/q5 singletons and, for /10, the other service phases.

    The denominator is by prediction, never by label. The original observation
    capture ends strictly before the final scheduled tick. For /10, additional
    sealed observations can refute a delivery beyond that cut, never renew it.
    The optional /10 set is local to the scorer. Do not export task keys.
    """
    rows = {(binding(row, task_bound=True), row['tick_ns']): row for row in records}
    arrivals = receiver_index(receiver, policy, rows, truth, timing, task_bound=True, strict_stream=True)
    events, facts, owners = defaultdict(list), defaultdict(dict), defaultdict(dict)
    invocations = defaultdict(dict)
    instances = defaultdict(dict)
    ledgers = defaultdict(dict)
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
        # A ledger or case list can legitimately mention unrelated roots.
        # Only the two execution edges bind a root to a particular invocation.
        if check_service_conflicts and fact.kind in (lineage.ORDERS, lineage.ANCHORS):
            # A positive partial row can contradict, but never authorize, a
            # peer. Neither a later omission nor a duplicate erases it.
            for root,value in fact.frame.rows:
                claims = ledgers[root]
                claim = fact.kind, value, key[4]
                claims[claim] = min(stamp, claims.get(claim, stamp))
        if fact.kind in (lineage.DISPATCH, lineage.RUNTIME):
            operation = key, fact.work_token, fact.execution_version
            for root,value in fact.frame.rows:
                seen = invocations[root]
                seen[operation] = min(stamp, seen.get(operation, stamp))
                # Preserve each clock separately. A same-clock update cannot
                # supersede a competing edge with an incomparable timestamp.
                claims = instances[lineage.execution_instance(key, fact, value)]
                target = root, key[4]
                claims[target] = min(stamp, claims.get(target, stamp))

    phases = PHASES if check_service_conflicts else WORK_PHASES
    counts = {phase: Counter() for phase in phases}
    outcomes = {phase: Counter() for phase in phases}
    checks = defaultdict(dict)

    def account(key, row, phase, result):
        outcomes[phase][result] += 1
        if (check_service_conflicts and withheld is not None
                and (result in DISAGREEMENTS or result in UNSUPPORTED)):
            withheld.add((key, row['tick_ns']))

    for (key, tick), row in rows.items():
        if len(row['phases']) != 1 or row['phases'][0] not in counts:
            continue
        phase = row['phases'][0]
        stats = counts[phase]
        stats['issued'] += 1
        received = arrivals.get((key, tick, 'combined'))
        stats['received'] += int(received is not None)
        token = _origin(row, phase, facts[key])
        conflict = None
        instance_conflict = None
        ledger_conflict = None
        owner_conflict = None
        if token is not None:
            owner_conflict = min((stamp if other[4] == key[4] else -1
                                  for other,stamp in owners[key[:3], token].items() if other != key),
                                 default=None)
        if token is not None and row.get('lineage_mode'):
            dispatch = facts[key][row['lineage_evidence'][lineage.DISPATCH]]
            root = dispatch.frame.rows[0][0]
            if check_service_conflicts:
                # _origin verified a positive local claim, available before
                # the original tick. Match the complete value, including its
                # effective time. Cross-clock contradictions cannot be ordered.
                kind = lineage.ORDERS if phase == 'q0' else lineage.ANCHORS
                ref = row['lineage_evidence'][kind]
                expected = dict(facts[key][ref].frame.rows)[root]
                ledger_conflict = min(
                    (stamp if clock == key[4] else -1
                     for (channel,value,clock),stamp in ledgers[root].items()
                     if (channel,value) != (kind,expected)), default=None)
            operation = key, token, dispatch.execution_version
            # Unordered clocks cannot prove exclusivity. Within one clock,
            # a witness at receipt or later cannot change the prior result.
            conflict = min((stamp if other[0][4] == key[4] else -1
                            for other,stamp in invocations[root].items() if other != operation),
                           default=None)
            assigned = [facts[key][row['lineage_evidence'][kind]]
                        for kind in (lineage.DISPATCH, lineage.RUNTIME)]
            instance_conflict = min(
                (stamp if clock == key[4] else -1
                 for edge in assigned for _,value in edge.frame.rows
                 for (other,clock),stamp in instances[lineage.execution_instance(key, edge, value)].items()
                 if other != root), default=None)
        invalidators = (conflict, instance_conflict)
        if check_service_conflicts:
            invalidators += (ledger_conflict, owner_conflict)
        stats['supported_at_tick'] += int(token is not None and
                                         all(t is None or t >= tick for t in invalidators))
        origin, period, count, end = roster[key]
        if received is None:
            result = 'missing_receipt'
        elif token is None:
            result = 'unsupported_tick'
        elif (received > tick + policy['deadline_ns']
              or received >= min(tick + period, end, row['valid_until_ns'])):
            result = 'expired_delivery'
        elif not check_service_conflicts and received > origin + period * count:
            result = 'outside_capture'
        elif conflict is not None and conflict < received:
            result = 'ambiguous_root'
        elif instance_conflict is not None and instance_conflict < received:
            result = 'ambiguous_instance'
        elif owner_conflict is not None and owner_conflict < received:
            # Unknown ordering across clocks cannot demonstrate unique ownership.
            result = 'ambiguous_owner'
        elif ledger_conflict is not None and ledger_conflict < received:
            result = 'changed_support'
        else:
            # A timely receipt is strictly before the next tick, hence unique.
            checks[key][received] = (row, phase, token)
            continue
        account(key, row, phase, result)

    for key, pending in checks.items():
        observer = TaskPhaseObserver(key, sources, measured_work=True)
        origin, period, count, _ = roster[key]
        for view in decisions(observer, sources, _batches(events[key], pending), measured=True):
            row, phase, token = pending[view['tick_ns']]
            result = _at_receipt(observer, view, row, phase, token, facts[key],
                                 check_service_conflicts=check_service_conflicts)
            # /10 also checks the prefix between the final tick and receipt.
            # A damaged stream can mask a withdrawal or a queue exit. It
            # cannot prove either event, but must not become mere silence.
            invalid = check_service_conflicts and result == 'invalid_input'
            if view['tick_ns'] > origin + period * count and result not in DISAGREEMENTS and not invalid:
                result = 'outside_capture'
            account(key, row, phase, result)

    report = {}
    for phase, stats in counts.items():
        reasons = outcomes[phase]
        report[phase] = dict(issued=stats['issued'], received=stats['received'],
                             supported_at_tick=stats['supported_at_tick'], renewed_by_receipt=reasons['renewed'],
                             observed_disagreements=sum(reasons[k] for k in DISAGREEMENTS),
                             outcomes=dict(sorted(reasons.items())))
    return dict(per_phase=report, scope='observer_evidence_strictly_before_receiver_timestamp',
                automatic_defender_action_authorized=False, use_time_execution_verified=False)
