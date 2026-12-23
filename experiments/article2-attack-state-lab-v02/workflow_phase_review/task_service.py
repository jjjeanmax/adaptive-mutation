"""Passive interpretation in a closed service scope. No phase names in service records."""
from bisect import bisect_left
from dataclasses import dataclass
from heapq import heappop, heappush

from .evaluate import names, natural, require
from .relation import PHASES
from .task_assignment import OPERATION, EXECUTION, verified
from . import task_lineage as lineage
from .task_secondary import (SECONDARY_INPUTS, SECONDARY_REASON, RETURN_FIELDS, SECONDARY_RESULTS,
                             mechanism, parse_item)
from workflow_queue_lineage.method import TARGET_DEPTH


REQUEST = 'task_client_calls'
RESULT = 'task_service_returns'
MAP = 'task_endpoint_boundaries'
SERVICE = frozenset((REQUEST, RESULT, MAP))
RESOURCE = 'task_asset_history'
FILE_CODES = {'q3':'A', 'q5':'B'}
CONTEXTS = {'incident_exclusive_task', 'benign_exclusive_task', 'session_incident_notice'}
CALL_FRAMES = frozenset((REQUEST, RESULT, lineage.AUDIT)) | SECONDARY_INPUTS


def call_claims(key, item):
    """IDs name source calls across all five roles within entity/session/epoch.

    Partial frames can prove presence. Different cuts, pages and sources are
    witnesses of the same call, not additional independent operations.
    """
    if item.kind not in CALL_FRAMES:
        return
    owner = key, item.work_token, item.execution_version
    for ref, _ in item.frame.rows:
        tx = ref if item.kind in (REQUEST, RESULT) else ref[0]
        yield (key[:3], tx), owner


def validate_registry(sources, queue_kind):
    groups = [set(p['kinds']) for p in sources.values()]
    unclassified = any(p.get('without_purpose') is True for p in sources.values())
    linked = any(g & lineage.CHANNELS for g in groups)
    if linked:
        require(unclassified and any(g & SECONDARY_INPUTS for g in groups),
                'attribution requires unclassified operations and downstream evidence')
    if not any(group & (SERVICE | {RESOURCE} | SECONDARY_INPUTS) for group in groups):
        require(not unclassified, 'a context-free registry requires service evidence')
        return
    inputs = SERVICE
    if any(RESOURCE in group for group in groups):
        inputs = SERVICE | {RESOURCE, queue_kind}
    if any(group & SECONDARY_INPUTS for group in groups):
        inputs = SERVICE | {RESOURCE, queue_kind} | SECONDARY_INPUTS
    if linked:
        inputs = inputs | lineage.CHANNELS
    # No ready-made mechanism witnesses or fallback to an unrelated work census.
    roles = inputs | {OPERATION, EXECUTION}
    for kind in roles:
        require(groups.count({kind}) == 1, 'one isolated source required for each service role')
    remaining = [g for g in groups if not g <= roles]
    require(all(g and (g <= CONTEXTS or g <= {'task_completion_recorded', 'task_provenance_recorded'})
                for g in remaining) and sum(bool(g & CONTEXTS) for g in remaining) == int(not unclassified)
            and all(len(g) == 1 for g in groups if g & roles),
            'service scope requires a separate context and no assigned mechanisms')


@dataclass(frozen=True)
class Frame:
    complete: bool
    rows: tuple

    @classmethod
    def parse(cls, body):
        require(type(body.get('complete')) is bool and type(body.get('items')) is list
                and names([body.get('operation_id')]) and natural(body.get('operation_version'))
                and body['operation_version'] > 0, 'invalid service frame')
        rows = {}
        kind = body['kind']
        for item in body['items']:
            require(type(item) is dict, 'invalid service entry')
            if kind in lineage.CHANNELS:
                key, value = lineage.parse_item(kind, item, body['asof_ns'])
            elif kind in SECONDARY_INPUTS:
                require(natural(body.get('asof_ns')), 'bad observation cut')
                key, value = parse_item(kind, item, body['asof_ns'])
            elif kind == RESOURCE:
                require(set(item) == {'endpoint','scope','access_ns','target_ns'}
                        and names([item['endpoint']]) and names([item['scope']])
                        and all(item[k] is None or natural(item[k]) for k in ('access_ns','target_ns')),
                        'invalid asset history')
                key = item['endpoint']
                value = item['scope'], item['access_ns'], item['target_ns']
            elif kind == MAP:
                require(set(item) == {'endpoint','zone','external'} and names([item['endpoint']])
                        and names([item['zone']]) and type(item['external']) is bool, 'invalid boundary entry')
                key = item['endpoint']
                value = item['zone'], item['external']
            else:
                extra = {'fields'} if kind == REQUEST else {'items','access'}
                require(set(item) == {'id','src','dst','channel'} | extra
                        and names([item['id']]) and names([item['src'], item['dst']])
                        and (item['channel'] is None or names([item['channel']])), 'invalid transaction entry')
                key = item['id']
                base = item['src'], item['dst'], item['channel']
                if kind == REQUEST:
                    require(names(item['fields']), 'invalid requested fields')
                    value = (*base, tuple(sorted(item['fields'])))
                else:
                    entries = item['items']
                    require((entries is None or names(entries)) and
                            (item['access'] is None or type(item['access']) is bool), 'invalid service response')
                    value = (*base, None if entries is None else tuple(sorted(entries)), item['access'])
            require(key not in rows, 'duplicate service entry')
            rows[key] = value
        return cls(body['complete'], tuple(sorted(rows.items())))


def match(calls, returns, zones, *, assets=None, scope=None, start=None):
    """Only matched observations of *all* calls can close the set in this restricted scope."""
    if not calls or calls.keys() != returns.keys():
        return []
    if len(set(zones.values())) != len({zone for zone, _ in zones.values()}):
        return []
    phases = set()
    for ref, (src, dst, channel, fields) in calls.items():
        a, b, handle, entries, access = returns[ref]
        if (src, dst, channel) != (a, b, handle) or src not in zones or dst not in zones:
            return []
        origin, outside = zones[src]
        target, public = zones[dst]
        if public:
            return []
        if (fields == ('items',) and entries and access is None and channel is None and outside):
            phases.add('q1')
        elif fields == ('access',) and entries is None and access is not None and channel is None:
            phases.add('q2')
        elif (fields == ('channel',) and entries is access is None and channel is not None
              and not outside and origin != target):
            phases.add('q4')
        elif (assets and not outside and origin == target and entries and access is channel is None
              and dst in assets and assets[dst][0] == scope):
            _, opened, targeted = assets[dst]
            if fields == ('items',) and opened is not None and opened < start:
                phases.add('q3')
            elif (fields == ('content',) and entries == (scope,) and targeted is not None
                  and targeted < start):
                phases.add('q5')
            else:
                return []
        else:
            return []
    return sorted(phases)


def invocation_conflicts(queue, token, start, *, file_use=None):
    """A job-specific token cannot predate registration or change service kind.

    Check positive facts even on partial cuts. A different old job may
    legitimately have used this queue before the current registration.
    """
    return {ref for stamp,(census,ref) in queue.history.items()
            if (stamp < start or file_use is False)
            and any(item[0] == token for item in census.items)}


def return_conflicts(queue, token, start, returns):
    """A received page has already left the queue, but a sent page may still be in transit.

    The caller has bound the returned prefix to one three-page file operation.
    Compare only positive observations of this token. A simultaneous snapshot
    has no established order relative to the receipt.
    """
    conflicts = set()
    for stamp, (census, ref) in queue.history.items():
        if stamp < start:
            continue
        for owner, code, _, remaining in census.items:
            if owner == token and code == 'B' and any(
                    returned < stamp and part > TARGET_DEPTH - remaining
                    for (_, part), (returned, _, _) in returns.items()):
                conflicts.add(ref)
    return conflicts


class _CallPrefix:
    """Cumulative identifiers for one channel and version, in arbitrary arrival order."""

    def __init__(self):
        self.complete = []
        self.positive = []

    def conflict(self, item):
        return self.observe(item.start_ns, item.evidence_id,
                            frozenset(k for k, _ in item.frame.rows), item.frame.complete)

    def observe(self, stamp, ref, ids, complete):
        # Full sets are nested. The first later full set must contain all
        # incoming facts, including those from an incomplete or delayed cut.
        index = bisect_left(self.complete, stamp, key=lambda c: c[0])
        later = self.complete[index] if index < len(self.complete) else None
        if later and not ids <= later[1]:
            return later[2]
        if not complete:
            for k in ids:
                heappush(self.positive, (stamp, k, ref))
            return None

        # A late full set must also contain every earlier positive. Retain
        # just the first witness per covered ID, even after many refreshes.
        first = {k: (stamp, k, ref) for k in ids}
        while self.positive and self.positive[0][0] <= stamp:
            evidence = heappop(self.positive)
            k = evidence[1]
            if k not in first:
                return evidence[2]
            first[k] = min(first[k], evidence)
        for evidence in first.values():
            heappush(self.positive, evidence)

        # Equal-sized full sets must be identical. Their latest timestamp
        # suffices for the later-set check. Insert once per distinct size.
        cut = stamp, ids, ref
        if index and len(self.complete[index-1][1]) == len(ids):
            self.complete[index-1] = cut
        elif not later or len(later[1]) != len(ids):
            self.complete.insert(index, cut)
        return None


class ServiceFrames:
    """One current cut. A superseded or conflicted frame cannot reappear after expiry."""

    def __init__(self, with_files=False, secondary=False, linked=False):
        self.inputs = SERVICE | {RESOURCE} if with_files else SERVICE
        self.secondary = secondary
        if secondary:
            self.inputs = self.inputs | SECONDARY_INPUTS
        self.linked = linked
        if linked:
            self.inputs = self.inputs | lineage.CHANNELS
        self.latest = {}
        self.conflicts = set()
        self.tokens = {}
        self.versions = {}
        self.range_by_version = {}
        self.observed = {}
        self.registers = {}
        self.call_prefixes = {}
        self.endpoint_history = {}
        self.boundary_changes = {}
        self.called_endpoints = {}
        self.zone_flags = {}
        self.used_zones = {}
        self.uncertain_versions = {}
        # A ledger may mention a different or a future invocation. Remember
        # positive claims by root across versions, but never use them as a grant.
        self.root_claims = {}

    def _record_assets(self, item):
        """Check each resource fact in source time, within this task and execution.

        A complete snapshot reports the most recent access and target registration.
        A later event may supersede a time, but cannot repair a previous complete
        snapshot by inserting a fact at or before its cut. Partial cuts only
        assert the positive facts that they contain.
        """
        stamp, ref = item.start_ns, item.evidence_id
        rows = {(endpoint, scope, field): when
                for endpoint, (scope, access, target) in item.frame.rows
                for field, when in (('access', access), ('target', target)) if when is not None}
        if any(when > stamp for when in rows.values()):
            self.conflicts.add(ref)
        cuts = self.registers.setdefault((item.execution_version, RESOURCE), {})
        for other, (history, complete, prior_ref) in cuts.items():
            if other <= stamp:
                cut, before, full, after, final = other, history, complete, rows, item.frame.complete
            else:
                cut, before, full, after, final = stamp, rows, item.frame.complete, history, complete
            if ((full and any(t <= cut and before.get(k) != t for k, t in after.items()))
                    or (final and any(after.get(k, -1) < t for k, t in before.items()))):
                self.conflicts.update((prior_ref, ref))
        cuts[stamp] = rows, item.frame.complete, ref

    def receive(self, item):
        version, token, stamp = item.execution_version, item.work_token, item.start_ns
        # A transaction has a single immutable caller and final return, even
        # across cuts. An opaque channel belongs to just one transaction.
        def remember(key, value):
            old, ref = self.observed.setdefault(key, (value, item.evidence_id))
            if old != value:
                self.conflicts.update((ref, item.evidence_id))

        remember(('cut', item.kind, stamp), (version, item.frame))
        if self.linked and item.kind in (MAP, REQUEST, RESULT):
            # There is no per-call topology version in this input format.
            # If either endpoint moved, the latest map cannot date a past
            # call. Do not mix unrelated endpoints or carry this ambiguity
            # to a new operation. Arrival order is deliberately irrelevant.
            if item.kind == MAP:
                endpoints = []
                for endpoint, zone in item.frame.rows:
                    endpoints.append(endpoint)
                    name, external = zone
                    flags = self.zone_flags.setdefault((version, name), {})
                    flags.setdefault(external, item.evidence_id)
                    self._check_zone(version, name)
                    old, ref = self.endpoint_history.setdefault(
                        (version,endpoint), (zone,item.evidence_id))
                    if old != zone:
                        self.boundary_changes.setdefault((version,endpoint), (ref,item.evidence_id))
            else:
                endpoints = {k for _,details in item.frame.rows for k in details[:2]}
                for endpoint in endpoints:
                    self.called_endpoints.setdefault((version,endpoint),item.evidence_id)
            for endpoint in endpoints:
                k = version,endpoint
                if k in self.called_endpoints and k in self.endpoint_history:
                    (name, _), source = self.endpoint_history[k]
                    self.used_zones.setdefault((version, name), (self.called_endpoints[k], source))
                    self._check_zone(version, name)
                if k in self.called_endpoints and k in self.boundary_changes:
                    refs = self.uncertain_versions.setdefault(version,set())
                    refs.update((*self.boundary_changes[k],self.called_endpoints[k]))
        if self.linked and item.kind in (REQUEST, RESULT) and not self.conflicts:
            prefix = self.call_prefixes.setdefault((version,item.kind), _CallPrefix())
            prior = prefix.conflict(item)
            if prior is not None:
                self.conflicts.update((prior,item.evidence_id))
        if self.linked and item.kind in (RESULT, RETURN_FIELDS) and not self.conflicts:
            # A result implies an earlier call, even on an incomplete cut.
            # A page bounds the call time, not the final service completion.
            # Neither is a substitute for an actual client observation.
            calls = self.call_prefixes.setdefault((version, REQUEST), _CallPrefix())
            if item.kind == RESULT:
                witnesses = [(stamp, frozenset(k for k, _ in item.frame.rows))]
            else:
                witnesses = ((details[0], frozenset((tx,)))
                             for (tx, _), details in item.frame.rows)
            for upper, ids in witnesses:
                prior = calls.observe(upper, item.evidence_id, ids, False)
                if prior is not None:
                    self.conflicts.update((prior, item.evidence_id))
                    break
        if self.linked and item.kind == RESOURCE:
            self._record_assets(item)
        if self.linked and item.kind in (lineage.ORDERS, lineage.ANCHORS):
            for root, value in item.frame.rows:
                claims = self.root_claims.setdefault(root, {})
                claims.setdefault((item.kind, value), item.evidence_id)
        if item.kind in (lineage.DISPATCH, lineage.RUNTIME):
            if item.frame.complete:
                remember(('operation-origin', version, item.kind), item.frame.rows)
            # A partial cut cannot establish the full origin, but each
            # reported edge still commits its root and invocation identity.
            for root, (ident, _, _) in item.frame.rows:
                remember(('single-root', root), version)
                remember(('invocation', item.kind, ident), root)
        if self.linked and item.kind in (SECONDARY_INPUTS | lineage.CHANNELS):
            # Only a complete cut proves absence. A partial cut can still
            # contradict it with a positive fact, in either arrival order.
            rows = dict(item.frame.rows)
            cuts = self.registers.setdefault((version,item.kind), {})
            timestamp = 1 if item.kind in lineage.PARENTS else 0
            # The dispatch and process instance of a single version are fixed.
            # A partial cut may omit them but cannot add a second invocation
            # even if it reports an edge that started after the complete cut.
            fixed = item.kind in (lineage.DISPATCH, lineage.RUNTIME)
            for other, (history, complete, ref) in cuts.items():
                if ((complete and any((fixed or v[timestamp] <= other) and history.get(k) != v
                                      for k,v in rows.items()))
                        or (item.frame.complete and any(
                            (fixed or v[timestamp] <= stamp) and rows.get(k) != v
                            for k,v in history.items()))):
                    self.conflicts.update((ref, item.evidence_id))
            cuts[stamp] = rows, item.frame.complete, item.evidence_id
        if item.kind in SECONDARY_INPUTS or item.kind == lineage.AUDIT:
            for ref, details in item.frame.rows:
                remember(('single-file-call', version), ref[0])
                remember(('transaction', ref[0]), (version, token))
                remember((item.kind, ref), details)
        if item.kind in (REQUEST, RESULT):
            for ref, details in item.frame.rows:
                remember(('transaction', ref), (version, token))
                remember((item.kind, ref), details)
                if details[2] is not None:
                    remember(('channel', details[2]), ref)
        for index, key, value in ((self.tokens, token, version), (self.versions, version, token)):
            old, ref = index.setdefault(key, (value, item.evidence_id))
            if old != value:
                self.conflicts.update((ref, item.evidence_id))
        low, high = self.range_by_version.get(version, (item, item))
        self.range_by_version[version] = (min(low, item, key=lambda x:x.start_ns),
                                          max(high, item, key=lambda x:x.start_ns))
        old = self.latest.get(item.kind)
        if old is None or stamp > old.start_ns:
            self.latest[item.kind] = item
        elif stamp == old.start_ns and (version, token, item.frame) != (
                old.execution_version, old.work_token, old.frame):
            self.conflicts.update((old.evidence_id, item.evidence_id))

    def _check_zone(self, version, name):
        # A zone has one external flag, even across different endpoints.
        # A positive conflict in a partial map cannot be resolved by a newer
        # map without a per-call topology version. Absence is not a claim.
        key = version, name
        flags = self.zone_flags[key]
        if len(flags) > 1 and key in self.used_zones:
            refs = self.uncertain_versions.setdefault(version, set())
            refs.update(self.used_zones[key])
            refs.update(flags.values())

    def refine(self, row, register, receipt, active, queue):
        if not verified(row) or receipt is None or row.get('execution_evidence_id') != receipt.evidence_id:
            return
        tick = row['tick_ns']
        latest = register.latest
        version = latest.registration.version
        refs = {event.evidence_id for event in self.latest.values()} | self.conflicts
        bad = bool(self.conflicts)
        for v, (first, last) in self.range_by_version.items():
            previous = register.by_version.get(v)
            if (previous is None or first.work_token != previous.registration.token
                    or first.start_ns < previous.start_ns
                    or (v < version and last.start_ns >= register.by_version[v+1].start_ns)):
                bad = True
                refs.update([first.evidence_id, last.evidence_id])
        row['evidence_ids'] = sorted(set(row['evidence_ids']) | refs)
        if bad:
            row.update(reason='conflicting_service_scope', phases=list(PHASES), valid_until_ns=None,
                       context_only_phases=list(PHASES), context_only_evidence_ids=row['evidence_ids'])
            return
        if version in self.uncertain_versions:
            row.update(reason='endpoint_changed_in_operation', phases=list(PHASES),
                       service_status='conflict', work_evidence_used=False, valid_until_ns=None,
                       evidence_ids=sorted(set(row['evidence_ids']) | self.uncertain_versions[version]))
            return
        if self.linked:
            early = invocation_conflicts(queue, receipt.work_token, latest.start_ns)
            if early:
                row.update(reason='queue_before_registration', service_status='conflict',
                           phases=list(PHASES), work_evidence_used=False, valid_until_ns=None,
                           evidence_ids=sorted(set(row['evidence_ids']) | early))
                return
        frames = list(self.latest.values())
        if (len(frames) != len(self.inputs) or any(
                item.execution_version != version or item.work_token != receipt.work_token
                or item.start_ns != receipt.start_ns or tick >= item.end_ns or not item.frame.complete
                for item in frames)):
            row['service_status'] = 'incomplete'
            return
        options = {}
        if RESOURCE in self.inputs:
            if (row['queue_status'] != 'complete_census' or row['snapshot_ns'] != receipt.start_ns
                    or len(queue.ids) != 1):
                row['service_status'] = 'missing_joint_cut'
                return
            options = dict(assets=dict(self.latest[RESOURCE].frame.rows),
                           scope=row['binding'][3], start=latest.start_ns)
            refs.update(queue.ids)
        candidates = match(*(dict(self.latest[k].frame.rows) for k in (REQUEST, RESULT, MAP)), **options)
        used = False
        if options:
            items = queue.census.items
            if self.secondary:
                returns = dict(self.latest[RETURN_FIELDS].frame.rows)
                results = dict(self.latest[SECONDARY_RESULTS].frame.rows)
                if items:
                    calls = self.latest[REQUEST].frame.rows
                    if (len(items)!=1 or items[0][:3]!=(receipt.work_token,'B',TARGET_DEPTH)
                            or len(calls)!=1 or calls[0][1][3]!=('content',)):
                        candidates = []
                    else:
                        tx, (src,dst,channel,_) = calls[0]
                        zones = dict(self.latest[MAP].frame.rows)
                        response = dict(self.latest[RESULT].frame.rows)
                        scope = options['scope']
                        asset = options['assets'].get(dst)
                        if (not asset or asset[0]!=scope or channel is not None or src not in zones
                                or dst not in zones or zones[src]!=zones[dst] or zones[src][1]
                                or len(set(zones.values()))!=len({z for z,_ in zones.values()})
                                or response!={tx:(src,dst,None,(scope,),None)}):
                            candidates = []
                        else:
                            candidates = mechanism(returns,results,tx,options['start'],
                                                   TARGET_DEPTH-items[0][3],asset[1],asset[2])
                            used = bool(candidates)
                            if self.linked and used:
                                conflicts = return_conflicts(queue,receipt.work_token,options['start'],returns)
                                if conflicts:
                                    row.update(reason='queue_return_disagreement', service_status='conflict',
                                               phases=list(PHASES), valid_until_ns=None, work_evidence_used=False,
                                               evidence_ids=sorted(set(row['evidence_ids']) | conflicts))
                                    return
                elif returns or results or any(p in FILE_CODES for p in candidates):
                    candidates = []
                elif self.linked and candidates:
                    prior = invocation_conflicts(queue,receipt.work_token,latest.start_ns,file_use=False)
                    if prior:
                        row.update(reason='queue_service_disagreement', service_status='conflict',
                                   phases=list(PHASES), work_evidence_used=False, valid_until_ns=None,
                                   evidence_ids=sorted(set(row['evidence_ids']) | prior))
                        return
            elif any(p in FILE_CODES for p in candidates):
                if (len(candidates) != 1 or len(items) != 1 or items[0][:3] !=
                        (receipt.work_token, FILE_CODES[candidates[0]], TARGET_DEPTH)):
                    candidates = []
            elif items:
                candidates = []
        row['service_status'] = 'matched' if candidates else 'unresolved'
        if not candidates:
            return
        if row['reason'] == 'no_exclusive_task_context':
            candidates = ['q0', *candidates]
        elif row['phases'] != list(PHASES[1:]):
            return
        row.update(phases=candidates, reason='paired_service_records', work_evidence_used=True,
                   work_evidence_ids=sorted(refs), service_cut_ns=receipt.start_ns,
                   service_evidence={k:v.evidence_id for k,v in self.latest.items()})
        if used:
            row.update(reason=SECONDARY_REASON, secondary_code='B')
        if options:
            row['service_queue_id'], = queue.ids
        if len(candidates) == 1:
            ends = [e.end_ns for e in [latest, receipt, *frames, *active]
                    if e.kind in (self.inputs | CONTEXTS | {OPERATION, EXECUTION})]
            row['valid_until_ns'] = min(ends + ([queue.end] if options else []))
