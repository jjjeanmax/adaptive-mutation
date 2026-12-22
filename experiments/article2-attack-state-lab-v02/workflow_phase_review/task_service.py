"""Passive interpretation in a closed service scope. No phase names in service records."""
from dataclasses import dataclass

from .evaluate import names, natural, require
from .relation import PHASES
from .task_assignment import OPERATION, EXECUTION, verified
from workflow_queue_lineage.method import TARGET_DEPTH


REQUEST = 'task_client_calls'
RESULT = 'task_service_returns'
MAP = 'task_endpoint_boundaries'
SERVICE = frozenset((REQUEST, RESULT, MAP))
RESOURCE = 'task_asset_history'
FILE_CODES = {'q3':'A', 'q5':'B'}
CONTEXTS = {'incident_exclusive_task', 'benign_exclusive_task', 'session_incident_notice'}


def validate_registry(sources, queue_kind):
    groups = [set(p['kinds']) for p in sources.values()]
    unclassified = any(p.get('without_purpose') is True for p in sources.values())
    if not any(group & (SERVICE | {RESOURCE}) for group in groups):
        require(not unclassified, 'a context-free registry requires service evidence')
        return
    inputs = SERVICE
    if any(RESOURCE in group for group in groups):
        inputs = SERVICE | {RESOURCE, queue_kind}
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
            if kind == RESOURCE:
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


class ServiceFrames:
    """One current cut. A superseded or conflicted frame cannot reappear after expiry."""

    def __init__(self, with_files=False):
        self.inputs = SERVICE | {RESOURCE} if with_files else SERVICE
        self.latest = {}
        self.conflicts = set()
        self.tokens = {}
        self.versions = {}
        self.range_by_version = {}
        self.observed = {}

    def receive(self, item):
        version, token, stamp = item.execution_version, item.work_token, item.start_ns
        # A transaction has a single immutable caller and final return, even
        # across cuts. An opaque channel belongs to just one transaction.
        def remember(key, value):
            old, ref = self.observed.setdefault(key, (value, item.evidence_id))
            if old != value:
                self.conflicts.update((ref, item.evidence_id))

        remember(('cut', item.kind, stamp), (version, item.frame))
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
        if options:
            items = queue.census.items
            if any(p in FILE_CODES for p in candidates):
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
        if options:
            row['service_queue_id'], = queue.ids
        if len(candidates) == 1:
            ends = [e.end_ns for e in [latest, receipt, *frames, *active]
                    if e.kind in (self.inputs | CONTEXTS | {OPERATION, EXECUTION})]
            row['valid_until_ns'] = min(ends + ([queue.end] if options else []))
