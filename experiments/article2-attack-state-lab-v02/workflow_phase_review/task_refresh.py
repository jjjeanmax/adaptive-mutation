"""Passive per-task use-time checks, serialized with the actual operation owner."""
from copy import deepcopy
from threading import Lock

from .evaluate import binding, names, natural, require, roster_index
from .lab03_bridge import diagnose_task, read_execution
from .task_receiver import decision_digest
from .task_probe import Readback
from .task_assignment import Registration, execution_issuer, issuer
from .task_mandate import CHECK, CODES, GRANT, REVIEW, Mandates, mandate_issuer
from .task_replay import COMPLETION, QUEUE, TaskWorkSnapshots, read_observation
from .relation import ACTIVE, PHASE_REQUIREMENTS, PHASES


def required_references(row):
    """Keep provenance. Drop only separately identified work that did not affect the answer."""
    audit = set(row['evidence_ids'])
    if 'mandate_status' in row and row['phases'] == ['q0']:
        return frozenset(audit)
    work = row.get('work_evidence_ids')
    context = row.get('context_only_evidence_ids')
    if (row.get('work_evidence_used') is False and row.get('context_only_phases') == row['phases']
            and names(work) and names(context) and context and set(context).isdisjoint(work)
            and set(context).union(work) == audit):
        return frozenset(context)
    return frozenset(audit)


class TaskRefresh:
    """One local trusted stream and its owner, on one clock, with non-reused event IDs.

    The service registers scoped evidence references at its lifecycle boundary.
    It does not supply a phase. This object cannot authorize an intervention.
    A digest identifies a decision within the trusted receiver log, not its author.
    """

    def __init__(self, enrollment, clock, *, legacy_references_only=False, operation_owners=None):
        self._roster = deepcopy(enrollment)
        self._issuer = issuer(self._roster.get('sources', {}))
        self._service = execution_issuer(self._roster.get('sources', {}))
        self._executions = {}
        self._execution_conflict = False
        self._mandate = mandate_issuer(self._roster.get('sources', {}))
        self._scope = {}
        self._scope_index = {}
        self._scope_conflict = False
        policy = self._roster['sources'][self._mandate] if self._mandate else {}
        self._scope_grants = (Mandates(revocable=REVIEW in policy['kinds'],
                                       renew_each_tick=policy.get('renew_each_tick', False))
                              if self._mandate else None)
        self._scope_queue = TaskWorkSnapshots() if self._mandate else None
        require(not (legacy_references_only and self._issuer), 'cannot downgrade registered stream')
        self._legacy = legacy_references_only
        self._assignment = None
        self.key = binding(self._roster, task_bound=True)
        require(clock.domain == self.key[4], 'wrong local clock')
        self._origin, self._period, self._count, _ = roster_index(
            [self._roster], task_bound=True)[self.key]
        self._now = clock.now_ns
        self._lock = Lock()
        self._time = self._issued = self._arrived = -1
        self._last = self._origin
        self._latest = None
        self._closed = False
        self._retired_tick = None
        self._start = None
        self._refs = frozenset()
        self._used = set()
        self._version = 0
        self._order = 0
        self._operations = set()
        self._last_inspection = None
        self._challenges = set()
        self._ended_version = None
        self._progress = None
        self._readback_conflict = False
        self._operation_owners = operation_owners
        self._token = self._confirmation = None

    def _read_time(self):
        stamp = self._now()
        require(natural(stamp) and stamp >= self._time, 'backwards local clock')
        self._time = stamp
        self._order += 1
        return stamp

    def advance(self, evidence_ids, *, operation_id=None):
        """Install the next operation within this task and retire the preceding one."""
        require(not isinstance(evidence_ids, (str, bytes)), 'expected a collection of references')
        ids = list(evidence_ids)
        require(names(ids) and ids, 'missing or duplicated operation references')
        with self._lock:
            require(not self._closed and self._retired_tick is None and self._used.isdisjoint(ids),
                    'reopened or reused operation')
            if operation_id is not None:
                require(names([operation_id]) and operation_id not in self._operations, 'bad operation token')
            start = (self._read_time() if self._operation_owners is None
                     else self._operation_owners.register(self.key, operation_id, self._read_time))
            if operation_id is not None:
                self._operations.add(operation_id)
            self._token, self._confirmation = operation_id, None
            self._assignment = None
            self._executions.clear()
            self._execution_conflict = False
            self._progress = None
            self._readback_conflict = False
            self._refs = frozenset(ids)
            self._used.update(ids)
            self._start = start
            self._version += 1
            return start, self._order

    def bind_assignment(self, body, evidence_id):
        """Seal the owner's original order before external assertions enter the observer."""
        body = deepcopy(body)
        record = Registration.parse(body)
        with self._lock:
            require(not self._closed and self._assignment is None and self._issuer == body['source_id']
                    and binding(body, task_bound=True) == self.key and body['asof_ns'] == self._start
                    and record.token == self._token and record.version == self._version
                    and names([evidence_id]) and evidence_id in self._refs, 'foreign or repeated registration')
            available = self._read_time()
            self._assignment = dict(status='verified', **record.claim(self._start, evidence_id))
            self._bound_at = available
            return dict(available_ns=available, order=self._order)

    def observe_execution(self, evidence_id, source_id, body):
        """Receive a running-operation fact directly from the trusted service.

        The caller binds source_id to the service channel. An observer row
        cannot supply the fact or backdate its availability on this clock.
        """
        with self._lock:
            require(self._service and not self._closed and self._token is not None
                    and not self._execution_conflict, 'execution channel unavailable')
            # A failed trusted read breaks continuity for this operation. An
            # older positive receipt cannot cover a failed renewal.
            self._execution_conflict = True
            body = deepcopy(body)
            proof = dict(evidence_id=evidence_id, source_id=source_id, body=body, available_ns=self._read_time())
            event = read_execution(self.key, self._roster['sources'], proof)
            previous = self._executions.get(evidence_id)
            if (event.work_token != self._token or event.execution_version != self._version
                    or event.start_ns < self._start or previous and previous['body'] != body):
                raise ValueError('conflicting execution receipt')
            require(evidence_id in self._refs and proof['available_ns'] < event.end_ns,
                    'unregistered or expired execution receipt')
            # A retransmission must never move the original receipt time.
            stored = self._executions.setdefault(evidence_id, proof)
            self._execution_conflict = False
            return dict(available_ns=stored['available_ns'], order=self._order)

    def observe_scope(self, evidence_id, source_id, body):
        """Record trusted scope evidence on the owner clock, separately from decisions.

        A grant belongs to the next version, before advance. The lookup,
        optional review and queue belong to the running token. The earliest
        receipt is immutable.
        """
        body = deepcopy(body)
        with self._lock:
            require(self._mandate and not self._closed and not self._scope_conflict,
                    'mandate channel unavailable')
            now = self._read_time()
            # Keep the previous answer unusable if this trusted intake fails
            # mid-validation, including an unexpected reference or source.
            self._scope_conflict = True
            event = read_observation(self.key, self._roster['sources'], True, evidence_id, source_id,
                                     body, now, measured_work=True)
            require(event.kind in (GRANT, CHECK, REVIEW, QUEUE), 'expected grant, lookup, review or queue')
            previous = self._scope.get(evidence_id)
            if previous:
                require(previous['body'] == body, 'conflicting scope receipt')
                self._scope_conflict = False
                return dict(available_ns=previous['available_ns'], order=self._order)
            if event.kind == GRANT:
                version = self._version + 1
                require(body['operation_version'] == version and evidence_id not in self._used,
                        'grant must precede operation')
            else:
                version = self._version
                require(self._token is not None and evidence_id in self._refs and event.start_ns >= self._start,
                        'unregistered or earlier scope receipt')
                if event.kind in (CHECK, REVIEW):
                    require(body['operation_id'] == self._token and body['operation_version'] == version,
                            'foreign operation lookup')
            if event.kind == QUEUE:
                self._scope_queue.receive(event)
                require(not self._scope_queue.conflict_ids and len(self._scope_queue.ids) == 1
                        and self._scope_queue.asof == event.start_ns, 'conflicting scope queue')
            else:
                self._scope_grants.receive(event)
                require(not self._scope_grants.conflicts, 'conflicting scope observations')
            self._scope[evidence_id] = dict(evidence_id=evidence_id, source_id=source_id, body=body, available_ns=now)
            self._scope_index[version, event.kind] = evidence_id
            self._scope_conflict = False
            return dict(available_ns=now, order=self._order)

    def _renew_work(self, phase):
        return (self._scope_grants is not None and self._scope_grants.renew_each_tick
                and PHASE_REQUIREMENTS.get(phase, (None, None))[1] is not None)

    def _scope_proofs(self, row):
        phases = row.get('phases')
        if names(phases) and len(phases) == 1 and self._renew_work(phases[0]):
            ref = self._scope_index.get((self._version, QUEUE))
            return [self._scope[ref]] if not self._scope_conflict and ref in self._refs else None
        if phases != ['q0']:
            return None
        refs, work = row.get('mandate_evidence_ids'), row.get('work_evidence_ids')
        review = self._scope_index.get((self._version, REVIEW))
        kinds = (GRANT, CHECK, REVIEW) if review else (GRANT, CHECK)
        if (self._scope_conflict or not names(refs) or len(refs) != len(kinds) or not names(work) or len(work) != 1
                or not self._refs.issuperset(refs + work)):
            return None
        ids = [self._scope_index.get((self._version, kind)) for kind in (*kinds, QUEUE)]
        if set(ids[:-1]) != set(refs) or ids[-1:] != work:
            return None
        return [self._scope[ref] for ref in ids]

    def acknowledge(self, receipt, *, route, expected_sha256):
        """Only for the two local destinations. Route is bound to the receiver pipe, never a label."""
        require(route in ('service', 'exercise') and isinstance(receipt, dict)
                and set(receipt) == {'binding', 'task_id', 'operation_id', 'kind', 'received_ns', 'sha256'}
                and binding(receipt, task_bound=True) == self.key and receipt['kind'] == 'first'
                and natural(receipt['received_ns']) and receipt['sha256'] == expected_sha256
                and isinstance(expected_sha256, str) and len(expected_sha256) == 64
                and all(c in '0123456789abcdef' for c in expected_sha256), 'invalid recipient proof')
        with self._lock:
            require(not self._closed and self._token is not None and receipt['operation_id'] == self._token
                    and self._start <= receipt['received_ns'], 'not the current operation')
            at = self._read_time()
            require(receipt['received_ns'] <= at, 'future acknowledgment')
            if self._confirmation is not None:
                self._confirmation = None
                self._token = None
                raise ValueError('duplicate or conflicting acknowledgment')
            self._confirmation = dict(order=self._order, available_ns=at, operation_id=self._token,
                                      route=route, received_ns=receipt['received_ns'], sha256=expected_sha256)
            return self._confirmation.copy()

    def finish(self):
        with self._lock:
            require(not self._closed, 'already finished')
            end = self._read_time()
            self._closed = True
            self._confirmation = None
            self._executions.clear()
            self._scope.clear()
            self._scope_index.clear()
            self._refs = frozenset()
            return end, self._order

    def accept(self, row, receipt):
        """Publish the complete received pair. A more recent ambiguous tick supersedes older data."""
        row, receipt = deepcopy((row, receipt))
        require(receipt.get('decision_sha256') == decision_digest(row), 'missing or mismatched decision digest')
        with self._lock:
            ref = row.get('execution_evidence_id')
            proof = self._executions.get(ref) if isinstance(ref, str) and not self._execution_conflict else None
            scope = self._scope_proofs(row) if self._mandate else None
            report = diagnose_task(row, enrollment=self._roster, receipt=receipt,
                                   now_ns=receipt['received_ns'], execution=proof, scope_proofs=scope)
            tick, issued, arrived = report['tick_ns'], report['issued_ns'], report['received_ns']
            require(tick > self._last and issued >= self._issued and self._arrived <= arrived,
                    'reordered decision')
            available = self._read_time()
            require(arrived <= available, 'future decision')
            # A replacement observer can miss the original completion. Hold
            # the entire task after an admitted terminal delivery, including
            # when further rows arrive. Only finish() records an owner end.
            if self._retired_tick is None and (row.get('task_applicability') == 'closed'
                    or row.get('queue_status') == 'task_closed' or row.get('reason') == COMPLETION):
                self._retired_tick = tick
            self._last, self._issued, self._arrived = tick, issued, arrived
            cutoff = min(tick + self._period, self._roster.get('end_ns', tick + self._period))
            states = report['diagnostic_states']
            snapshot = row.get('work_at_snapshot')
            active = {r for r,c in CODES.items() if isinstance(snapshot,dict) and snapshot.get(c)==ACTIVE}
            self._latest = dict(tick_ns=tick, received_ns=arrived, available_ns=available,
                                observed_resources=active, mandate_code=row.get('mandate_code'),
                                decision_sha256=receipt['decision_sha256'],
                                phase=states[0] if states else None,
                                deadline_ns=min(cutoff, report['valid_until_ns']) if states else None,
                                evidence_ids=report['evidence_ids'], required=required_references(row),
                                blockers=report['blocking'], claim=row.get('operation_binding'),
                                execution_ref=ref, scope_queue=scope[-1]['evidence_id'] if scope else None,
                                scope_review=self._scope_index.get((self._version, REVIEW)),
                                baseline=row.get('unbound'), cutoff=cutoff)
            # Return a separate admission record for auditing, not a handle to internal state.
            return dict(tick_ns=tick, available_ns=available, order=self._order,
                        decision_sha256=receipt['decision_sha256'])

    def inspect(self):
        """Linearization point under the owner's lock. Always report a result and any uncertainty."""
        return self._inspect()

    def inspect_with_readback(self, resource, nonce, record):
        """Require a direct post-delivery service reply on the caller's trusted channel.

        The caller supplies its outstanding nonce and enrolled resource. Recheck
        ownership and deadlines at use, even after a successful service reply.
        """
        return self._inspect((resource, nonce, deepcopy(record), False))

    def recheck_owner(self, resource, nonce, record):
        """One scoped readback after an earlier check, without clearing a shared conflict.

        The service must uniquely bind the response on the caller's trusted
        channel. A new task, tick or lifecycle version needs a new check.
        """
        return self._inspect((resource, nonce, deepcopy(record), True))

    def _inspect(self, readback=None):
        with self._lock:
            previous = self._time
            if self._operation_owners is None:
                now, blocked = self._read_time(), None
            else:
                now, blocked = self._operation_owners.check(self.key, self._token, self._read_time)
            data = self._latest
            result = dict(checked_ns=now, order=self._order, latest_tick_ns=self._last if data else None,
                          decision_sha256=data['decision_sha256'] if data else None,
                          operation_version=self._version, stream_phase=None, owner_phase=None,
                          required_phase=None, confirmed_phase=None,
                          confirmation_order=self._confirmation['order'] if self._confirmation else None,
                          automatic_defender_action_authorized=False)
            retry = readback is not None and readback[3]
            if readback is not None and not retry and data is not None:
                challenge = readback[1]
                if not names([challenge]) or challenge in self._used or challenge in self._challenges:
                    return dict(result, status='readback_stale_or_reused')
                self._challenges.add(challenge)
                self._last_inspection = (data['decision_sha256'], self._version, readback[0])
            conflict = blocked == 'operation_conflict' and readback is not None and data is not None
            if blocked and not (conflict and retry):
                if not self._legacy and not self._mandate:
                    result['unbound_owner_phase'] = None
                # The registry conflict vetoes use, not a fully bound fact about
                # this specific task. Preserve completion through a later retry.
                if (conflict and self._retired_tick is None and self._ended_version != self._version
                        and not self._readback_conflict):
                    self._observe_readback(readback, data, previous, now)
                return dict(result, status=blocked)
            if data is None:
                return dict(result, status='no_delivery')
            if self._retired_tick is not None:
                return dict(result, status='retired', terminal_tick_ns=self._retired_tick)
            if self._ended_version == self._version:
                return dict(result, status='readback_ended')
            if self._readback_conflict:
                return dict(result, status='readback_conflict')
            if readback is not None:
                status = self._observe_readback(readback, data, previous, now)
                if status is not None:
                    return dict(result, status=status)
            if self._service and self._execution_conflict:
                return dict(result, status='unverified_execution')
            if not self._legacy and not self._mandate:
                # This control is never read by any of the guarded output paths.
                result['unbound_owner_phase'] = None
                old = data['baseline']
                if (isinstance(old, dict) and not self._closed and self._start is not None
                        and self._start < data['tick_ns'] and natural(old.get('valid_until_ns'))
                        and now < min(data['cutoff'], old['valid_until_ns'])
                        and names(old.get('evidence_ids')) and old['evidence_ids']
                        and self._refs.issuperset(old['evidence_ids'])
                        and names(old.get('phases')) and len(old['phases']) == 1 and old['phases'][0] in PHASES):
                    result['unbound_owner_phase'] = old['phases'][0]
            if data['phase'] is None:
                return dict(result, status='unsupported', blocking=list(data['blockers']))
            if now >= data['deadline_ns']:
                return dict(result, status='expired')
            registered = (self._assignment is not None and self._assignment == data['claim']
                          and self._token == self._assignment['operation_id'] and self._bound_at < data['tick_ns']
                          and now < self._start + self._roster['sources'][self._issuer]['max_age_ns'])
            if self._service and (not registered or data['execution_ref'] not in self._executions):
                return dict(result, status='unverified_execution')
            # A newly received review (including a revocation) retires the
            # previous evidence bundle immediately, even before the next tick.
            if self._mandate and data['phase'] == 'q0' and (
                    self._scope_conflict or not self._refs.issuperset(data['evidence_ids'])
                    or data['scope_review'] != self._scope_index.get((self._version, REVIEW))
                    or data['scope_queue'] != self._scope_index.get((self._version, QUEUE))):
                return dict(result, status='unverified_mandate')
            if self._renew_work(data['phase']) and (
                    self._scope_conflict or not self._refs.issuperset(data['evidence_ids'])
                    or data['scope_queue'] != self._scope_index.get((self._version, QUEUE))):
                return dict(result, status='unverified_work_renewal')
            result['stream_phase'] = data['phase']
            if self._closed:
                return dict(result, status='finished')
            if not self._legacy and not registered:
                return dict(result, status='unverified_assignment')
            if (self._start is not None and self._start < data['tick_ns']
                    and self._refs.issuperset(data['required'])):
                result['required_phase'] = data['phase']
                route = {'q0': 'service', 'q3': 'exercise', 'q5': 'exercise'}.get(data['phase'])
                if self._confirmation is not None and self._confirmation['route'] == route:
                    result['confirmed_phase'] = data['phase']
                result['confirmation_status'] = ('no_registered_mapping' if route is None else
                                                 'no_confirmation' if self._confirmation is None else
                                                 'consistent' if result['confirmed_phase'] else 'route_conflict')
            if (self._start is None or self._start >= data['tick_ns']
                    or not self._refs.issuperset(data['evidence_ids'])):
                return dict(result, status='operation_changed')
            return dict(result, status='current', owner_phase=data['phase'])

    def _observe_readback(self, readback, data, previous, now):
        """Under the task lock, validate and remember progress without authorizing use."""
        resource, nonce, record, retry = readback
        if self._operation_owners is None or self._token is None or self._legacy:
            return 'missing_operation_registry'
        if not self._service or not self._issuer or self._execution_conflict:
            return 'unverified_execution'
        if not isinstance(resource, str) or resource not in ('directory','file'):
            return 'invalid_resource'
        if self._closed:
            return 'finished'
        check = Readback(self.key, self._token, self._version, resource)
        expected = PHASE_REQUIREMENTS.get(data['phase'],(None,None))[1]
        if (expected and CODES[resource] != expected
                or data['mandate_code'] and CODES[resource] != data['mandate_code']
                or data['observed_resources'] and resource not in data['observed_resources']):
            return 'resource_conflict'
        if retry:
            prior = self._last_inspection
            if prior != (data['decision_sha256'], self._version, resource) or previous < data['available_ns']:
                return 'no_prior_check'
            if not names([nonce]) or nonce in self._used or nonce in self._challenges:
                return 'readback_stale_or_reused'
            self._challenges.add(nonce)
        state = check.validate('inspect', nonce, record,
                               after_ns=previous if retry else data['available_ns'], before_ns=now)
        # A terminal observation cannot expire into a positive one. Its
        # binding and receipt window were checked for this version above.
        if state == 'ended':
            self._ended_version = self._version
        if state != 'running':
            return 'readback_' + state
        if now >= record['sent_ns'] + self._roster['sources'][self._service]['max_age_ns']:
            return 'readback_stale_or_reused'
        self._used.add(nonce)
        reply = record['reply']
        seq, stamp, parts = reply['seq'], reply['local_ns'], reply['parts']
        if self._progress is not None:
            # Compare only within this service and operation. Other tasks may
            # consume sequence numbers and monotonic clock readings can tie.
            old_seq, old_stamp, old_parts = self._progress
            if seq <= old_seq or stamp < old_stamp or parts < old_parts:
                self._readback_conflict = True
                return 'readback_conflict'
        self._progress = seq, stamp, parts
        return None
