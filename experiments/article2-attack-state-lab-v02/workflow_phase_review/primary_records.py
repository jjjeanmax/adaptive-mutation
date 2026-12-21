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


def _content_digests(raw):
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
                    yield from _objects(parse(line))
                except (ValueError, UnicodeError, RecursionError):
                    continue
    else:
        yield whole
        yield from _objects(data, skip_root=True)


def _objects(data, *, skip_root=False):
    pending = [data]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            if not (skip_root and value is data) and len(value) > 1 and not METADATA.issuperset(value):
                yield _json_digest(value)
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)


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

    def remember(data, roles):
        for fingerprint in _content_digests(data):
            raw_roles[fingerprint].update(roles)

    origin_roles = defaultdict(set)
    usage = defaultdict(set)
    for ref,ids_for_ref in links.items():
        require(names(ids_for_ref) and ids_for_ref and set(ids_for_ref)<=records.keys(),
                'missing or unknown primary record link')
        target = observed[ref] if ref in observed else reviewed[ref]
        role = 'online' if ref in observed else target['kind']
        for rid in ids_for_ref:
            item = records[rid]
            require(isinstance(item,dict) and set(item)=={'source_id','file','sha256','binding','task_id'},
                    'invalid primary record')
            require(binding(item,task_bound=True)==binding(target,task_bound=True),
                    'foreign primary task binding')
            usage[rid].add(role)
    require(usage.keys()==records.keys(),'unlinked primary record')
    for origin in (*truth['online_source_ids'],receiver):
        origin_roles[normalize(origin)].add('online')
    for ref in reviewed.values():
        for name in ('authority','source_id'):
            origin_roles[normalize(ref[name])].add(ref['kind'])
    origin_roles[normalize(owner['source_id'])].add('holder')
    for ref in observed.values():
        for path, digest in [('file','sha256'),('observation_file','observation_sha256')]:
            data = pinned(anchored(root,ref[path]),ref[digest])
            remember(data, ('online',))
    for file, field in [('predictions.jsonl','predictions_sha256'),('receiver.json','receiver_sha256'),
                        ('observations.json','observations_sha256')]:
        data = pinned(anchored(root,file),owner[field])
        remember(data, ('scored_output',))
    for path in {ref['file'] for ref in reviewed.values()} | {'truth.json','cohort_attestation.json',
                'primary_records.json','manifest.json','source_registration.json','external_plan.json',
                'roster.json','delivery_policy.json'}:
        data = anchored(root,path).read_bytes()
        remember(data, ('scored_output',))
    for rid, item in records.items():
        roles = usage[rid]
        origin_roles[normalize(item['source_id'])].update(roles)
        data = pinned(anchored(root,item['file']),item['sha256'])
        require(data.strip(),'empty primary record')
        remember(data, roles)
    if any(len(part)>1 for part in usage.values()):
        errors.add('shared_primary_record_id')
    if any(len(part)>1 for part in origin_roles.values()):
        errors.add('shared_primary_origin')
    if any((set(ROLES) & part) and len(part)>1 for part in raw_roles.values()):
        errors.add('shared_or_derived_primary_content')
    return dict(records=len(records),links=len(links),per_role={
        role:sum(role in group for group in usage.values()) for role in ROLES},
        conflicts=sorted(errors),primary_records_sha256=owner['primary_records_sha256'],
        independence_basis='declared_lineage_and_local_bytes_subject_to_holder_review')
