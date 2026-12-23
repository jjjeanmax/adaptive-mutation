"""Audit disjoint origin records on the holder's machine, after predictions are sealed.

This verifies declared bindings and actual source bytes, not the authenticity
of a custodian or the interpretation of a source-specific document.
"""
from collections import defaultdict
from hashlib import sha256
import json
from unicodedata import category

from .evaluate import anchored, binding, names, natural, parse, pinned, require
from .task_replay import source_alias

PROFILE = 'Lab02-primary-record-index/1'
ROLES = ('online','context_review','phase_review')
ATTRIBUTION_PROFILES = frozenset(f'Lab02-prospective-external-phase-test/{n}' for n in (7, 8, 9, 10))
CONTEXT_KINDS = frozenset(('benign_exclusive_task','incident_exclusive_task','session_incident_notice'))
ATTRIBUTION_KINDS = frozenset(('task_order_ledger','task_incident_anchors','task_dispatch_edge',
                               'task_runtime_edge','task_use_audit'))
# Shared task coordinates and document descriptors are expected across
# independent sources. A match on these alone does not identify an event.
METADATA = frozenset({
    'profile', 'schema', 'schema_version', 'version', 'format', 'authority', 'source_id',
    'binding', 'task_id', 'session_id', 'entity_id', 'scope_id', 'epoch', 'clock_domain',
    'receiver_clock_domain', 'group_id', 'record_id', 'evidence_id', 'file', 'sha256',
    'observation_file', 'observation_sha256', 'metadata', 'meta', 'timestamp', 'asof_ns',
    'start_ns', 'end_ns', 'available_ns',
})


def normalize(value):
    require(isinstance(value,str) and source_alias(value) and
            not any(category(ch) in ('Cf','Cc') for ch in value),'invalid primary identity')
    return source_alias(value)


def identity_errors(truth, receiver, holder):
    online, evidence = truth['online_evidence'], truth['evidence']
    errors = set()
    roles = {source_alias(k) for k in (*truth['online_source_ids'],receiver)}
    roles.update(source_alias(row[k]) for row in evidence.values() for k in ('source_id','authority'))
    if source_alias(holder) in roles:
        errors.add('holder_overlaps_observer_or_review')
    refs = [*online,*evidence]
    aliases = {source_alias(k) for k in refs}
    if (len(aliases)!=len(refs) or '' in aliases
            or any(category(ch) in ('Cc','Cf') for ref in refs for ch in ref)):
        errors.add('ambiguous_evidence_identifier')
    return sorted(errors)


def _json_digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def _channel(event):
    kind = event.get('kind') if isinstance(event,dict) else None
    if not isinstance(kind,str):
        return 'online'
    if kind in CONTEXT_KINDS:
        return 'task_context'
    return kind if kind in ATTRIBUTION_KINDS else 'online'


def _event_digest(event):
    # Native producer names need not be the names assigned by the online adapter.
    # Keep every other field, including binding, event time and operation version
    # when present. In /7 the owner's registration binds context at its start time.
    return _json_digest({k:v for k,v in event.items() if k != 'source_id'})


def _content_digests(raw, events=None, producers=None, observations=None):
    """Compare whole files and complete event objects inside envelopes and lists.

    For fragments, ignore individual values, arrays and one-field objects.
    Bindings and phase arrays can agree across independent records.
    """
    try:
        data = parse(raw)
        whole = _json_digest(data)
    except (ValueError, UnicodeError, RecursionError):
        # A multi-record journal may itself be JSON Lines. Preserve the byte
        # check for binary and other native formats even when parsing fails.
        yield sha256(raw).hexdigest()
        if b'\n' in raw:
            for line in raw.splitlines():
                if not line.strip():
                    continue
                try:
                    yield from _objects(parse(line), events=events, producers=producers,
                                        observations=observations)
                except (ValueError, UnicodeError, RecursionError):
                    continue
    else:
        yield whole
        yield from _objects(data, skip_root=True, events=events, producers=producers,
                            observations=observations)


def _objects(data, *, skip_root=False, events=None, producers=None, observations=None):
    pending = [(data,None)]
    while pending:
        value,address = pending.pop()
        if isinstance(value, dict):
            # A normalized journal can contain several tasks. A match on a
            # different record_id cannot establish the indicated row's link.
            if observations is not None and value.get('profile')=='Lab02-normalized-observation-record/1':
                address = value.get('record_id')
                if not names([address]):
                    # Preserve the byte and producer checks even on malformed
                    # journal rows. No valid primary id can match this key.
                    address = ''
            if events is not None and {'binding','task_id','asof_ns','kind'} <= value.keys():
                # Check the payload even if a copy changes the adapter's source name.
                fingerprint = _event_digest(value)
                yield fingerprint
                if producers is not None and 'source_id' in value:
                    producers.add(normalize(value['source_id']))
                if _channel(value) != 'online':
                    sources = events.setdefault(fingerprint, set())
                    if 'source_id' in value:
                        sources.add(normalize(value['source_id']))
                elif observations is not None:
                    observations[address].add(fingerprint)
            if not (skip_root and value is data) and len(value) > 1 and not METADATA.issuperset(value):
                yield _json_digest(value)
            pending.extend((child,address) for child in value.values())
        elif isinstance(value, list):
            pending.extend((child,address) for child in value)


def canonical_digest(raw):
    """Whole-file fingerprint, retaining support for native formats."""
    return next(_content_digests(raw))


def review_format(root,truth):
    seen = set()
    for ref in truth['evidence'].values():
        if ref['sha256'] not in seen:
            act = parse(pinned(anchored(root,ref['file']),ref['sha256']))
            if set(act) != {'profile','source_id','authority','assertions'}:
                return False
            seen.add(ref['sha256'])
    return True


def verify(root,truth,owner,receiver):
    fixed = owner['primary_records_fixed_utc_ns']
    require(natural(fixed) and owner['plan_fixed_utc_ns'] < fixed < owner['truth_unsealed_utc_ns'],
            'primary register must be fixed before unblinding')
    index = parse(pinned(anchored(root,'primary_records.json'),owner['primary_records_sha256']))
    require(isinstance(index,dict) and set(index)=={'profile','records','links','plan_sha256'}
            and index['profile']==PROFILE and index['plan_sha256']==owner['plan_sha256']
            and isinstance(index['records'],dict) and isinstance(index['links'],dict),
            'invalid primary register or study')
    records,links = index['records'],index['links']
    observed, reviewed = truth['online_evidence'],truth['evidence']
    require(set(links)==set(observed)|set(reviewed),'primary links do not cover the sealed evidence')
    ids = {normalize(k) for k in records}
    require(len(ids)==len(records),'ambiguous primary record identifier')
    errors = set()
    raw_roles = defaultdict(set)
    plan = parse(pinned(anchored(root,'external_plan.json'),owner['plan_sha256']))
    profile = plan['profile']
    strict = profile in ATTRIBUTION_PROFILES
    attribution = {}
    channels = {}
    origin_roles = defaultdict(set)

    # Keep event matching for the five attribution roles unchanged. The /10
    # producer boundary additionally follows the sealed service registry,
    # including adapters that did not emit on this evaluation grid.
    by_adapter = {}
    if profile == 'Lab02-prospective-external-phase-test/10':
        registry = parse(pinned(anchored(root,'source_registration.json'),plan['registration_sha256']))
        for alias, descriptor in registry['sources'].items():
            kinds = descriptor['kinds']
            if set(kinds) <= {'task_completion_recorded','task_provenance_recorded'}:
                role = 'lifecycle'
            elif set(kinds) <= CONTEXT_KINDS:
                role = 'task_context'
            else:
                require(len(kinds)==1,'ambiguous service adapter')
                role = kinds[0]
            by_adapter[normalize(alias)] = role
            origin_roles[normalize(alias)].add(role)

    def remember(data, roles, events=None, producers=None, observations=None):
        for fingerprint in _content_digests(data, events, producers, observations):
            raw_roles[fingerprint].update(roles)

    # Read the sealed observations themselves. A holder's primary index cannot
    # reclassify activity evidence as proof of assignment or of incident linkage.
    sealed_events = {}
    for ref, entry in observed.items():
        data = pinned(anchored(root,entry['observation_file']),entry['observation_sha256'])
        event = parse(data) if strict else None
        channel = _channel(event)
        adapter = normalize(entry['source_id'])
        channels[ref] = by_adapter.get(adapter,channel)
        if channel != 'online':
            attribution[ref] = _event_digest(event)
        elif by_adapter and isinstance(event,dict):
            sealed_events[ref] = _event_digest(event)
        origin_roles[adapter].add(channels[ref])
        remember(data, (channels[ref],), {} if strict else None)
        remember(pinned(anchored(root,entry['file']),entry['sha256']), (channels[ref],))

    usage = defaultdict(set)
    assigned = defaultdict(set)
    expected = defaultdict(set)
    known = set(sealed_events.values())
    for ref,ids_for_ref in links.items():
        require(names(ids_for_ref) and ids_for_ref and set(ids_for_ref)<=records.keys(),
                'missing or unknown primary record link')
        target = observed[ref] if ref in observed else reviewed[ref]
        role = channels[ref] if ref in observed else target['kind']
        for rid in ids_for_ref:
            item = records[rid]
            require(isinstance(item,dict) and set(item)=={'source_id','file','sha256','binding','task_id'},
                    'invalid primary record')
            require(binding(item,task_bound=True)==binding(target,task_bound=True),
                    'foreign primary task binding')
            usage[rid].add(role)
            if ref in attribution:
                assigned[rid].add(ref)
            elif ref in sealed_events:
                # Multiple receipts can legitimately name the same event.
                expected[rid].add(sealed_events[ref])
    require(usage.keys()==records.keys(),'unlinked primary record')
    for origin in truth['online_source_ids']:
        if not origin_roles[normalize(origin)]:
            origin_roles[normalize(origin)].add('online')
    origin_roles[normalize(receiver)].add('delivery_receiver' if by_adapter else 'online')
    for ref in reviewed.values():
        for name in ('authority','source_id'):
            origin_roles[normalize(ref[name])].add(ref['kind'])
    origin_roles[normalize(owner['source_id'])].add('holder')
    for file, field in [('predictions.jsonl','predictions_sha256'),('receiver.json','receiver_sha256'),
                        ('observations.json','observations_sha256')]:
        data = pinned(anchored(root,file),owner[field])
        remember(data, ('scored_output',))
    for path in {ref['file'] for ref in reviewed.values()} | {'truth.json','cohort_attestation.json',
                'primary_records.json','manifest.json','source_registration.json','external_plan.json',
                'roster.json','delivery_policy.json'}:
        data = anchored(root,path).read_bytes()
        remember(data, ('scored_output',))
    confirmed = set()
    files_for_ref = defaultdict(set)
    for rid, item in records.items():
        roles = usage[rid]
        origin_roles[normalize(item['source_id'])].update(roles)
        data = pinned(anchored(root,item['file']),item['sha256'])
        require(data.strip(),'empty primary record')
        # A canonical event may be embedded in a native envelope. Additional
        # opaque native records are allowed but cannot establish a match.
        events = {} if strict else None
        producers = set() if by_adapter else None
        observations = defaultdict(set) if rid in expected else None
        remember(data, roles, events, producers, observations)
        if observations:
            # Reject positive evidence of a swap within a channel, including
            # a different operation of the same task. Opaque native files do
            # not establish content equivalence. The separate autonomy review
            # requires a positive normalized match on every link.
            if any(addr is not None for addr in observations):
                # Another row, or an unaddressed copy appended to the file,
                # cannot cancel a contradiction at the declared record_id.
                mismatch = observations.get(rid) != expected[rid]
            else:
                visible = observations[None] & known
                mismatch = bool(visible) and not expected[rid] <= visible
            if mismatch:
                errors.add('foreign_observation_event')
        for source in producers or ():
            origin_roles[source].update(roles)
        if rid in assigned:
            files_for_ref[canonical_digest(data)].update(assigned[rid])
        if events:
            refs = assigned.get(rid, ())
            for sources in events.values():
                for source in sources:
                    origin_roles[source].update(roles)
            if len(refs) != 1 or events.keys() != {attribution[ref] for ref in refs}:
                errors.add('foreign_attribution_event')
            else:
                confirmed.update(refs)
    if len(confirmed) != len(attribution):
        errors.add('missing_attribution_event')
    if any(len(refs)>1 for refs in files_for_ref.values()):
        errors.add('reused_attribution_record')
    if any(len(part)>1 for part in usage.values()):
        errors.add('shared_primary_record_id')
    if any(len(part)>1 for part in origin_roles.values()):
        errors.add('shared_primary_origin')
    if any(len(part)>1 for part in raw_roles.values()):
        errors.add('shared_or_derived_primary_content')
    report = {}
    online_roles = set(channels.values())
    if strict:
        report['attribution'] = dict(required_events=len(attribution), confirmed_events=len(confirmed),
                                     channels=len({channels[ref] for ref in attribution}))
    return dict(records=len(records),links=len(links),per_role={
        role:sum((bool(online_roles & group) if role=='online' else role in group)
                 for group in usage.values()) for role in ROLES},
        conflicts=sorted(errors),primary_records_sha256=owner['primary_records_sha256'],
        **report,
        independence_basis='declared_lineage_and_local_bytes_subject_to_holder_review')
