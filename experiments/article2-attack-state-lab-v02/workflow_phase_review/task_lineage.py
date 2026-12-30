"""Passive operation attribution from two paths to an execution-specific root.

A root is the unique invocation of a job, never an identity, account or host.
An order or a case marker alone is not evidence that an operation descends
from that invocation. Do not recover the root from a label or final outcome.
"""
from .evaluate import names, natural, require
from .relation import PHASES
from .task_assignment import valid_digest, verified
from .task_secondary import SECONDARY_RESULTS, SECONDARY_REASON

ORDERS = 'task_order_ledger'
ANCHORS = 'task_incident_anchors'
DISPATCH = 'task_dispatch_edge'
RUNTIME = 'task_runtime_edge'
AUDIT = 'task_use_audit'
PARENTS = frozenset((ORDERS, ANCHORS, DISPATCH, RUNTIME))
CHANNELS = PARENTS | {AUDIT}
PROFILE = 'Lab02-prospective-external-phase-test/8'


def execution_instance(key, edge, value):
    """Source-local job/process instance within one host, session and epoch."""
    return key[:3], edge.source_id, edge.kind, value[0]


def parse_item(kind, item, cut):
    require(natural(cut), 'invalid lineage snapshot')
    if kind == AUDIT:
        require(set(item)=={'id','part','observed_ns','input_digest','found_ids','write_id'}
                and names([item['id']]) and natural(item['part']) and item['part'] in (1,2)
                and natural(item['observed_ns']) and item['observed_ns']<=cut
                and valid_digest(item['input_digest']), 'invalid database observation')
        hits, oid = item['found_ids'], item['write_id']
        require((names(hits) and hits and oid is None) or (hits is None and names([oid])),
                'expected one measured database result')
        return (item['id'],item['part']), (item['observed_ns'],item['input_digest'],
                                          tuple(sorted(hits)) if hits else None,oid)
    fields = {ORDERS: ('ticket','approved_ns'), ANCHORS: ('case_ref','confirmed_ns'),
              DISPATCH: ('job','sent_ns'), RUNTIME: ('process','started_ns')}
    ident, timestamp = fields[kind]
    attestation = {DISPATCH:'exclusive',RUNTIME:'isolated'}.get(kind)
    extra = {attestation} if attestation else set()
    require(set(item)=={'root',ident,timestamp} | extra and names([item['root'],item[ident]])
            and natural(item[timestamp]) and item[timestamp]<=cut, 'invalid execution edge')
    if attestation:
        require(type(item[attestation]) is bool, 'missing isolated invocation attestation')
        return item['root'], (item[ident], item[timestamp], item[attestation])
    return item['root'], (item[ident], item[timestamp])


def corroborated(frames):
    """Match the whole returned prefix to a second store-side activity channel."""
    observed = dict(frames[AUDIT].frame.rows)
    reported = dict(frames[SECONDARY_RESULTS].frame.rows)
    if observed.keys()!=reported.keys():
        return False
    for part, (stamp, digest, hits, oid) in observed.items():
        used, query, found, stored, target = reported[part]
        if (stamp < used or digest != (query or stored) or hits!=found or oid!=target):
            return False
    return True


def resolve(frames, start):
    """Return a context set before looking at the service action."""
    # task_replay imports this module while registering the observation kinds.
    from .task_replay import distinct_sources

    orders, anchors, launches, processes = (
        dict(frames[k].frame.rows) for k in (ORDERS, ANCHORS, DISPATCH, RUNTIME))
    if len(launches)!=1 or len(processes)!=1 or launches.keys()!=processes.keys():
        return 'unlinked'
    # Compare source identities, not the source-local job and process numbers.
    sources = [frames[k].source_id for k in (DISPATCH, RUNTIME)]
    if not names(sources) or not distinct_sources(sources):
        return 'unlinked'
    root, (_, sent, exclusive) = next(iter(launches.items()))
    _, started, isolated = processes[root]
    if not exclusive or not isolated or not sent<=started<=start:
        return 'unlinked'
    authorized = root in orders and orders[root][1]<=sent
    attributed = root in anchors and anchors[root][1]>=started
    if root in orders and root in anchors:
        return 'conflict'
    if authorized:
        return 'ordered'
    if attributed:
        return 'linked'
    return 'unresolved'


def refine(row, state, register, receipt, queue, *, pickup=None):
    """Narrow a no-purpose service pair only after both paths and the outcome agree."""
    row['lineage_mode'] = True
    if (not verified(row) or receipt is None or state.conflicts
            or row.get('execution_evidence_id') != receipt.evidence_id
            or row.get('service_status')!='matched' or row['phases'][0]!='q0'
            or len(row['phases'])<2 or not row.get('work_evidence_used')):
        return
    frames = state.latest
    if not corroborated(frames):
        row.update(phases=list(PHASES), reason='outcome_disagreement', service_status='conflict',
                   valid_until_ns=None, work_evidence_used=False)
        return
    status = resolve(frames, register.latest.start_ns)
    if status in ('ordered', 'linked'):
        # The selected root occurs in both execution edges and one fresh
        # ledger. Prior positive claims may contradict this selection, even
        # when received late or as part of an incomplete, older version.
        root, = dict(frames[DISPATCH].frame.rows)
        history = state.root_claims[root]
        if len(history) > 1:
            status = 'conflict'
            row['evidence_ids'] = sorted(set(row['evidence_ids']) | set(history.values()))
            row['context_only_evidence_ids'] = sorted(
                set(row['context_only_evidence_ids']) | set(history.values()))
    if pickup is not None:
        match = pickup.match(row, state, register.latest)
        # Keep both explanations when the permitted list has no unique,
        # independent execution witness, or when attribution disagrees.
        if match is None or status not in ('unlinked', match[0]):
            status = 'unconfirmed_pickup'
        else:
            status, end = match
    row['lineage_status'] = status
    parents = {k:row['service_evidence'].pop(k) for k in sorted(PARENTS)}
    row['lineage_evidence'] = parents
    row['context_only_evidence_ids'] = sorted(set(row['context_only_evidence_ids']) | set(parents.values()))
    row['work_evidence_ids'] = sorted(set(row['work_evidence_ids'])-set(parents.values()))
    if status=='ordered':
        row.update(phases=['q0'],context_only_phases=['q0'],reason='corroborated_order',
                   work_evidence_used=False)
    elif status=='linked':
        row.update(phases=row['phases'][1:],context_only_phases=list(PHASES[1:]))
    if len(row['phases'])==1:
        row['valid_until_ns'] = min(register.latest.end_ns,receipt.end_ns,
                                    *(v.end_ns for v in frames.values()),queue.end)
        if pickup is not None:
            row['valid_until_ns'] = min(row['valid_until_ns'], end)


def supported(row):
    """Structural check. The scored cohort also reproduces inputs and original delivery."""
    p = row['phases'][0]
    parents = row.get('lineage_evidence')
    claim = row.get('operation_binding')
    refs,ctx = row.get('evidence_ids'),row.get('context_only_evidence_ids')
    support = row.get('service_evidence')
    if (row.get('shadow_pickup') or row.get('shadow_routes') or row.get('secondary_mode') is not True
            or row.get('lineage_mode') is not True
            or type(parents)!=dict or parents.keys()!=PARENTS or not names(list(parents.values()))
            or type(support)!=dict or AUDIT not in support or not names(ctx) or not names(refs)
            or not names([row.get('execution_evidence_id')]) or not verified(row)
            or set(ctx)!=set(parents.values()) | {
                claim['evidence_id'],row.get('execution_evidence_id')} or len(ctx)!=6
            or row.get('lineage_status')!=('ordered' if p=='q0' else 'linked')
            or type(row.get('unbound'))!=dict or row['unbound'].get('phases')!=list(PHASES)
            or row.get('reason')!=('corroborated_order' if p=='q0' else
                                     SECONDARY_REASON if p in ('q3','q5') else 'paired_service_records')):
        return False
    return True
