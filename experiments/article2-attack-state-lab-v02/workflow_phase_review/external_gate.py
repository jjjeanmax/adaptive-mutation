"""Predeclared descriptive endpoints for a held-out, owner-attested corporate phase cohort."""
import argparse
from collections import defaultdict, deque
import json
from pathlib import Path
from unicodedata import category

from . import delivery_endpoint
from .evaluate import (PHASES, TASK_PROFILE, anchored, binding, load_archive, natural, parse, pinned, require,
                       roster_index)
from .matched_controls import QueueControls, WORK_PHASES
from .joint_controls import compare_joint
from .task_changes import continuous_labels
from .task_replay import WORK_INPUT, TaskPhaseObserver, read_observation, source_alias, validate_sources
from .task_secondary import SECONDARY_INPUTS
from .task_service import CALL_FRAMES, call_claims
from .task_lineage import CHANNELS, DISPATCH, RUNTIME, ORDERS, ANCHORS, PROFILE as LINEAGE_USE_PROFILE
from .task_lineage import execution_instance
from .task_stream import WORK_VERSION, decisions
from .transition_endpoint import transition_report
from .receipt_work import receipt_work_report
from .matched_risk import audit_matched_controls, MIN_CURRENT, MAX_EXCLUSION
from . import primary_records
from .incident_requirements import assess as assess_incidents
from .operation_validation import OperationAudit


PROFILE = 'Lab02-prospective-external-phase-test/1'
CURRENT_PROFILE = 'Lab02-prospective-external-phase-test/2'
MATCHED_PROFILE = 'Lab02-prospective-external-phase-test/3'
TRANSITION_PROFILE = 'Lab02-prospective-external-phase-test/4'
LINEAGE_PROFILE = 'Lab02-prospective-external-phase-test/5'
SUBGROUP_PROFILE = 'Lab02-prospective-external-phase-test/6'
JOINT_PROFILE = 'Lab02-prospective-external-phase-test/7'
INCIDENT_PROFILE = 'Lab02-prospective-external-phase-test/9'
OPERATION_PROFILE = 'Lab02-prospective-external-phase-test/10'
INCIDENT_PROFILES = (INCIDENT_PROFILE, OPERATION_PROFILE)
INVOCATION_PROFILES = (LINEAGE_USE_PROFILE, *INCIDENT_PROFILES)
JOINT_PROFILES = (JOINT_PROFILE, *INVOCATION_PROFILES)
RISK_PROFILES = (SUBGROUP_PROFILE, *JOINT_PROFILES)
LINEAGE_PROFILES = (LINEAGE_PROFILE, *RISK_PROFILES)
TRANSITION_PROFILES = (TRANSITION_PROFILE, *LINEAGE_PROFILES)
MATCHED_PROFILES = (MATCHED_PROFILE, *TRANSITION_PROFILES)
STRICT_PROFILES = (CURRENT_PROFILE, *MATCHED_PROFILES)
OWNER_PROFILE = 'Lab02-external-holdout-attestation/1'
SEALED_PROFILE = 'Lab02-external-holdout-attestation/2'
REGISTRATION = 'Lab02-task-source-registration/1'
ARM = 'combined'


def digest(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def prepare(plan):
    fields = {'profile', 'method_commit', 'roster_sha256', 'policy_sha256', 'registration_sha256',
              'min_timely_singleton_fraction', 'max_truth_exclusion_fraction'}
    targets = ['min_timely_singleton_fraction', 'max_truth_exclusion_fraction']
    if isinstance(plan, dict) and plan.get('profile') in TRANSITION_PROFILES:
        fields.update({'min_confirmed_transition_fraction', 'max_transition_delay_ns'})
        targets.append('min_confirmed_transition_fraction')
        delay = plan.get('max_transition_delay_ns')
        require(natural(delay) and delay > 0, 'positive transition delay bound required')
    require(isinstance(plan, dict) and set(plan) == fields and plan['profile'] in (PROFILE, *STRICT_PROFILES),
            'invalid test plan')
    commit = plan['method_commit']
    require(isinstance(commit, str) and len(commit) == 40 and all(c in '0123456789abcdef' for c in commit),
            'method revision must be pinned')
    require(all(digest(plan[k]) for k in ('roster_sha256', 'policy_sha256', 'registration_sha256')),
            'invalid enrollment, source registration or policy pin')
    for name in targets:
        value = plan[name]
        require(isinstance(value, list) and len(value) == 2 and all(natural(x) for x in value) and
                0 <= value[0] <= value[1] and value[1] > 0, 'expected a rational criterion')
    require(plan['min_timely_singleton_fraction'][0] > 0, 'a zero timely success target tests nothing')
    if plan['profile'] in RISK_PROFILES:
        require(tuple(plan['min_timely_singleton_fraction']) == MIN_CURRENT
                and tuple(plan['max_truth_exclusion_fraction']) == MAX_EXCLUSION,
                f"profile /{plan['profile'].split('/')[-1]} fixes the accuracy and exclusion thresholds")
    if plan['profile'] in TRANSITION_PROFILES:
        require(plan['min_confirmed_transition_fraction'][0] > 0, 'positive transition target required')
    return plan


def matches_fraction(count, n, fraction, *, minimum):
    left, right = count * fraction[1], n * fraction[0]
    return left >= right if minimum else left <= right


def decide(endpoint, plan, missing, *, control_matching=None, incident_transitions=None, lineage=None,
           matched_risk=None, operation_validation=None):
    """Use exact count bounds, preserving unresolved deliveries and the size of the unlabelled region."""
    reasons = list(missing)
    joint = plan['profile'] in JOINT_PROFILES
    if plan['profile'] in LINEAGE_PROFILES:
        if lineage is None:
            reasons.append('missing_primary_record_audit')
        else:
            reasons.extend(lineage['conflicts'])
    if plan['profile'] in MATCHED_PROFILES:
        if control_matching is None:
            reasons.append('missing_control_matching_audit')
        else:
            if joint:
                summary = control_matching.get('summary', {})
                if (summary.get('status') != 'matched' or not summary.get('common_strata')
                        or not summary.get('eligible_control_ticks')):
                    reasons.append('incomplete_joint_file_matching')
            for phase in ('q3', 'q5'):
                counts = control_matching[phase]
                require(counts['matched_ticks'] + counts['unmatched_ticks']
                        == endpoint['per_phase'][phase]['known_phase_ticks'], 'inconsistent matching denominator')
                if counts['unmatched_ticks']:
                    reasons.append(phase + ':unmatched_ordinary_operations')
    primary = 'current_correct' if plan['profile'] in STRICT_PROFILES else 'timely_correct'
    failed, unresolved = [], []
    if plan['profile'] in RISK_PROFILES:
        if matched_risk is None:
            reasons.append('missing_matched_control_risk')
        else:
            controls = matched_risk['matched_q0']
            if joint:
                n = (control_matching or {}).get('summary', {}).get('eligible_control_ticks', 0)
                subsets = controls['by_incident_phase']
                if (not n or controls['all']['known_phase_ticks'] != n or set(subsets) != {'q3', 'q5'}
                        or any(s['known_phase_ticks'] != n or s['code'] != 'B' for s in subsets.values())):
                    reasons.append('incomplete_joint_control_risk')
                uses = controls.get('same_secondary_use',{})
                for phase in ('q3','q5'):
                    if not uses.get('guaranteed_disjoint_matches',{}).get(phase):
                        reasons.append(phase+':no_same_use_control')
                    group = uses.get('ordinary_by_phase',{}).get(phase,{})
                    if group.get('status')=='criteria_not_met':
                        failed.append('same_use_q0:'+phase)
                    elif group.get('status')!='meets_targets':
                        unresolved.append('same_use_q0:'+phase)
            for kind, group in (('all', controls['all']), *controls['by_incident_phase'].items()):
                name = 'matched_q0:' + kind
                if group['status'] == 'criteria_not_met':
                    failed.append(name)
                elif group['status'] != 'meets_targets':
                    unresolved.append(name)
    if plan['profile'] in TRANSITION_PROFILES:
        if incident_transitions is None:
            reasons.append('missing_transition_audit')
        else:
            summary = incident_transitions['all']
            n = summary['transitions']
            confirmed = summary[ARM]['confirmed']
            require(natural(n) and natural(confirmed) and confirmed <= n
                    and incident_transitions['max_transition_delay_ns'] == plan['max_transition_delay_ns'],
                    'inconsistent transition audit')
            if not n:
                reasons.append('no_incident_transition')
            elif not matches_fraction(confirmed, n, plan['min_confirmed_transition_fraction'], minimum=True):
                failed.append('incident_transitions:confirmed')
    known = endpoint['all']['known_phase_ticks']
    unknown = endpoint['all']['unknown_phase_ticks']
    if not known:
        reasons.append('no_independently_labelled_task_ticks')
    if endpoint['timing_mode'] != 'live' or endpoint['receiver_sha256'] is None:
        reasons.append('no_original_receiver_timing')
    for phase in PHASES:
        record = endpoint['per_phase'][phase]
        n, arm = record['known_phase_ticks'], record[ARM]
        if n == 0:
            reasons.append(phase + ':no_known_ticks')
            continue
        if arm['receipts_known'] == 0:
            reasons.append(phase + ':no_receiver_evidence')
        for metric, boundary, minimum in (
            (primary, plan['min_timely_singleton_fraction'], True),
            ('truth_exclusion', plan['max_truth_exclusion_fraction'], False),
        ):
            lo, hi = arm[metric + '_count_bounds']
            worst, best = (lo, hi) if minimum else (hi, lo)
            if not matches_fraction(best, n, boundary, minimum=minimum):
                failed.append(phase + ':' + metric)
            elif not matches_fraction(worst, n, boundary, minimum=minimum):
                unresolved.append(phase + ':' + metric)
    additional = {}
    if plan['profile'] in INCIDENT_PROFILES:
        checks = assess_incidents(endpoint, plan, matched_risk, incident_transitions,
                                  require_use=plan['profile']==OPERATION_PROFILE)
        additional['group_audit'] = checks['summary']
        reasons.extend(checks['missing'])
        failed.extend(checks['failed'])
        unresolved.extend(checks['unresolved'])
        # A single pair per class does not cover the rest of the demand.
        use = (matched_risk or {}).get('matched_q0', {}).get('same_secondary_use', {})
        for p in ('q3', 'q5'):
            required = endpoint['per_phase'][p]['known_phase_ticks']
            if not required or use.get('guaranteed_disjoint_matches', {}).get(p) != required:
                reasons.append(p + ':incomplete_same_use_matching')
    if plan['profile'] == OPERATION_PROFILE:
        if not operation_validation:
            reasons.append('operations:missing_audit')
        else:
            reasons.extend(operation_validation['missing'])
            failed.extend(operation_validation['failed'])
            unresolved.extend(operation_validation['unresolved'])
    if reasons:
        status = 'not_evaluable'
    elif failed:
        status = 'criteria_not_met'
    elif unresolved:
        status = 'not_evaluable'
    else:
        status = 'observed_cohort_meets_criteria'
    return {**additional, 'status': status, 'missing': reasons, 'failed_observed_endpoints': failed,
            'plan_profile': plan['profile'], 'primary_delivery_endpoint': primary,
            'endpoints_indeterminate_due_to_missing_receipts': unresolved,
            'known_phase_ticks': known, 'unknown_phase_ticks': unknown,
            'per_phase': endpoint['per_phase'], 'per_group': endpoint['per_group']}


def consistent_assertions(assertions):
    """Intervals are half open. A shorter nested assertion cannot end a longer one."""
    latest = defaultdict(dict)
    for row in sorted(assertions, key=lambda a: a['start_ns']):
        by_value = latest[binding(row, task_bound=True), row['kind']]
        value = row['value']
        if any(end > row['start_ns'] and other != value for other, end in by_value.items()):
            return False
        by_value[value] = max(row['end_ns'], by_value.get(value, 0))
    return True


def invisible_role_codepoint(truth, receiver, holder):
    """Reject control and formatting characters in raw role IDs before normalization."""
    def invisible(value):
        return any(category(char) in ('Cc', 'Cf') for char in value)

    return (any(invisible(value) for value in (*truth['online_source_ids'], receiver, holder))
            or any(invisible(row[k]) for row in truth['evidence'].values() for k in ('source_id', 'authority')))


def cohort_identity_issue(membership):
    """Block ambiguous /10 pseudonyms without rewriting signed identifiers.

    Compare entire session coordinates. A SID alone may be local to a host
    or an epoch. Parallel tasks in one exact session are legitimate.
    """
    groups, sessions = {}, {}
    for key, group in membership.items():
        session = key[:3]
        for value in (*session, group):
            if (not source_alias(value) or value != value.strip()
                    or any(category(ch) in ('Cc', 'Cf') for ch in value)):
                return 'invalid_cohort_pseudonym'
        if groups.setdefault(source_alias(group), group) != group:
            return 'ambiguous_group_pseudonym'
        alias = tuple(source_alias(v) for v in session)
        if sessions.setdefault(alias, session) != session:
            return 'ambiguous_session_pseudonym'
    return None


def overlapping_review_roles(truth, receiver):
    """Detect reused identities across review roles, regardless of which field names them."""
    operational = {source_alias(name) for name in (*truth['online_source_ids'], receiver)}
    roles = {'context_review': set(), 'phase_review': set()}
    for record in truth['evidence'].values():
        roles[record['kind']].update(source_alias(record[k]) for k in ('source_id', 'authority'))
    context, phase = roles['context_review'], roles['phase_review']
    return bool(context & phase or operational & (context | phase))


def joint_reference_gap(roster, truth):
    """Audit the shared validity of both reviews, including spans without ticks.

    The archive already validates every selected interval against its two
    references. Check the converse for external qualification. Within one
    review kind, overlapping assertions must agree (consistent_assertions).
    """
    events = defaultdict(lambda: defaultdict(list))
    for row in truth['evidence'].values():
        key = binding(row, task_bound=True)
        origin, _, _, horizon = roster[key]
        start, end = max(row['start_ns'], origin), min(row['end_ns'], horizon)
        if start < end:
            events[key][start].append((row['kind'], row['value'], end))
    for row in truth['intervals']:
        if row['context'] != 'unknown' and row['phase'] is not None:
            key = binding(row, task_bound=True)
            events[key][row['start_ns']].append(('selected', None, row['end_ns']))
            # A gap starts when two reviews first overlap or a selected
            # fragment ends. Review expiry alone can only end an overlap.
            events[key].setdefault(row['end_ns'], [])

    missing = False
    for boundaries in events.values():
        active = {}
        for t in sorted(boundaries):
            for kind, value, end in boundaries[t]:
                if kind not in active or end > active[kind][0]:
                    active[kind] = end, value
            context_end, context = active.get('context_review', (0, None))
            phase_end, phase = active.get('phase_review', (0, None))
            if t < min(context_end, phase_end):
                if (context == 'benign') != (phase == 'q0'):
                    return 'conflicting_reference_assertions'
                if t >= active.get('selected', (0, None))[0]:
                    missing = True
    return 'incomplete_joint_reference_coverage' if missing else None


def registered_sources(raw, online_ids=None, *, profile=None):
    doc = parse(raw)
    require(isinstance(doc, dict) and set(doc) == {'profile', 'sources'} and doc['profile'] == REGISTRATION,
            'expected a task source registry')
    sources = doc['sources']
    validate_sources(sources, measured_work=True)
    kinds = {k for policy in sources.values() for k in policy['kinds']}
    require((kinds & SECONDARY_INPUTS) == (SECONDARY_INPUTS if profile in JOINT_PROFILES else set()),
            'joint file sources require both channels and a joint profile')
    require(kinds & CHANNELS == (CHANNELS if profile in INVOCATION_PROFILES else set()),
            'attribution sources require a complete /8 or /9 registry')
    require(sources and (online_ids is None or set(sources) == set(online_ids)),
            'source list differs from registration')
    return sources


def invocation_conflict(folder, sources, observations, *, check_ledgers=False, check_calls=False):
    """Audit exclusive invocations, their ledgers (/9+) and service calls (/10).

    This is selection of eligible archives, never a feature of an earlier
    prediction. Only execution edges bind roots. Shared ledgers may legitimately
    describe unrelated invocations, including roots from other sessions.
    """
    owners = {}
    instances = {}
    claims = defaultdict(set)
    kinds = {DISPATCH, RUNTIME}
    calls = {}
    shared = False
    if check_calls:
        kinds.update(CALL_FRAMES)
    if check_ledgers:
        kinds.update((ORDERS, ANCHORS))
    edge_sources = {name for name,policy in sources.items() if kinds & set(policy['kinds'])}
    for ref,receipt in observations.items():
        src = receipt['source_id']
        if src not in edge_sources:
            continue
        key = binding(receipt,task_bound=True)
        raw = pinned(anchored(folder,receipt['observation_file']),receipt['observation_sha256'])
        try:
            edge = read_observation(key,sources,True,ref,src,parse(raw),receipt['available_ns'],
                                    measured_work=True)
        except ValueError:
            return 'invalid_invocation_edge'
        if edge.kind in CALL_FRAMES:
            for call, owner in call_claims(key, edge):
                if calls.setdefault(call, owner) != owner:
                    shared = True
            continue
        if edge.kind in (ORDERS, ANCHORS):
            for root, value in edge.frame.rows:
                claims[root].add((edge.kind, value))
            continue
        owner = key,edge.work_token,edge.execution_version
        for root,value in edge.frame.rows:
            if owners.setdefault(root,owner) != owner:
                return 'ambiguous_invocation_root'
            if instances.setdefault(execution_instance(key,edge,value),root) != root:
                return 'ambiguous_invocation_instance'
    # Only relevant roots count. A shared ledger may contain unrelated rows.
    # No time ordering across observers or domains is inferred here.
    if any(len(claims[root]) > 1 for root in owners):
        return 'inconsistent_invocation_ledger'
    if shared:
        return 'ambiguous_service_call'
    return None


def archived_batches(grid, events):
    origin, period, count, _ = grid
    pending = deque(sorted(events, key=lambda event: event[0]))
    for index in range(1, count + 1):
        tick = origin + period * index
        batch = []
        while pending and pending[0][0] < tick:
            batch.append(pending.popleft())
        yield tick, batch, None


def reproducible(folder, roster, sources, observations, records, *, controls=None):
    """Replay the same registered prefix as the live observer, without label or timing substitution."""
    events = defaultdict(list)
    for ref, receipt in observations.items():
        key = binding(receipt, task_bound=True)
        raw = pinned(anchored(folder, receipt['observation_file']), receipt['observation_sha256'])
        event = dict(evidence_id=ref, source_id=receipt['source_id'], body=parse(raw))
        if controls is not None:
            controls.track(key, sources, event, receipt['available_ns'])
        events[key].append((receipt['available_ns'], json.dumps(event, allow_nan=False)))
    issued = {(binding(row, task_bound=True), row['tick_ns']): row for row in records}
    for key, grid in roster.items():
        observer = TaskPhaseObserver(key, sources, measured_work=True)
        previous = None
        for expected in decisions(observer, sources, archived_batches(grid, events[key]), measured=True):
            if controls is not None:
                # Sample the original causal prefix even when nothing was issued.
                controls.observe(observer, expected)
            original = issued.pop((key, expected['tick_ns']), None)
            if original is None:
                # The endpoint continues to count this scheduled tick as missing.
                continue
            if previous is not None and (original['issued_ns'] is None or original['issued_ns'] < previous):
                return False
            previous = original['issued_ns']
            expected.update(type='decision', observer_profile=WORK_VERSION, issued_ns=original['issued_ns'])
            actual = {k: v for k, v in original.items() if k != 'branch_issued_ns'}
            if json.dumps(expected, sort_keys=True) != json.dumps(actual, sort_keys=True):
                return False
    return not issued


def score(folder, plan_sha, manifest_sha=None, attestation_sha=None, predictions_sha=None, receiver_sha=None,
          primary_records_sha=None):
    """Pins supplied independently by the holder are trust inputs, never discovered in the archive."""
    folder = Path(folder).resolve(strict=True)
    plan = prepare(parse(pinned(anchored(folder, 'external_plan.json'), plan_sha)))
    if not all((manifest_sha, attestation_sha, predictions_sha)):
        return {'status': 'not_evaluable', 'missing': ['externally_sealed_archive_and_owner_attestation_required'],
                'known_phase_ticks': None, 'unknown_phase_ticks': None}
    if plan['profile'] in LINEAGE_PROFILES and not primary_records_sha:
        return {'status': 'not_evaluable', 'missing': ['externally_sealed_primary_records_required'],
                'known_phase_ticks': None, 'unknown_phase_ticks': None}
    owner = parse(pinned(anchored(folder, 'cohort_attestation.json'), attestation_sha))
    fields = {'profile', 'source_id', 'plan_sha256', 'manifest_sha256', 'predictions_sha256',
              'method_commit', 'plan_fixed_utc_ns', 'predictions_fixed_utc_ns', 'truth_unsealed_utc_ns',
              'whole_incidents_held_out', 'production_observations', 'registration_sha256', 'groups',
              'autonomous_actor_linked_to_incident_tasks', 'controls_include_same_observed_operations'}
    require(isinstance(owner, dict) and owner.get('profile') in (OWNER_PROFILE, SEALED_PROFILE),
            'unknown cohort profile')
    sealed = owner['profile'] == SEALED_PROFILE
    with_lineage = plan['profile'] in LINEAGE_PROFILES
    if with_lineage:
        require(sealed, 'primary records require sealed inputs and receipts')
        require(digest(primary_records_sha) and owner.get('primary_records_sha256') == primary_records_sha,
                'primary register differs from independent seal')
        fields.update({'primary_records_sha256','primary_records_fixed_utc_ns'})
    if sealed:
        fields.update({'receiver_sha256', 'receiver_fixed_utc_ns', 'observations_sha256', 'observations_fixed_utc_ns'})
    require(set(owner) == fields,
            'invalid independent cohort attestation')
    require(isinstance(owner['source_id'], str) and owner['source_id'].strip() and
            owner['plan_sha256'] == plan_sha and owner['manifest_sha256'] == manifest_sha and
            owner['predictions_sha256'] == predictions_sha and owner['method_commit'] == plan['method_commit']
            and owner['registration_sha256'] == plan['registration_sha256'],
            'owner pins disagree with the predeclared study')
    registration = pinned(anchored(folder, 'source_registration.json'), plan['registration_sha256'])
    times = [owner[k] for k in ('plan_fixed_utc_ns', 'predictions_fixed_utc_ns', 'truth_unsealed_utc_ns')]
    require(all(natural(t) for t in times) and times[0] < times[1] < times[2], 'invalid holdout chronology')
    if sealed:
        require(digest(receiver_sha) and owner['receiver_sha256'] == receiver_sha
                and digest(owner['observations_sha256']), 'missing or inconsistent holdout seals')
        require(all(natural(owner[k]) and times[0] < owner[k] < times[2]
                    for k in ('receiver_fixed_utc_ns', 'observations_fixed_utc_ns')), 'invalid holdout chronology')
    require(all(type(owner[k]) is bool for k in ('whole_incidents_held_out', 'production_observations',
                'autonomous_actor_linked_to_incident_tasks', 'controls_include_same_observed_operations')),
            'expected explicit owner declarations')
    manifest = parse(pinned(anchored(folder, 'manifest.json'), manifest_sha))
    require(manifest.get('profile') == TASK_PROFILE and manifest['files_sha256']['roster.json'] == plan['roster_sha256'],
            'task-scoped enrollment differs from plan')
    policy = parse(pinned(anchored(folder, 'delivery_policy.json'), plan['policy_sha256']))
    require(policy['max_exclusion_risk'] == plan['max_truth_exclusion_fraction'], 'policy differs from plan')
    groups = owner['groups']
    require(isinstance(groups, dict) and set(groups) == {row['group_id'] for row in policy['groups']} and
            all(k in ('autonomous_incident', 'ordinary_control', 'unverified') for k in groups.values()),
            'group provenance does not cover the original enrollment')
    archive = load_archive(folder, manifest_sha, verify_document_index=sealed)
    _, raw_roster, records, truth, timing = archive
    roster = roster_index(raw_roster, task_bound=True)
    membership = delivery_endpoint.policy_settings(policy, roster, task_bound=True)
    if plan['profile'] == OPERATION_PROFILE:
        issue = cohort_identity_issue(membership)
        if issue:
            # Independent groups and service-call ownership cannot be counted reliably.
            return dict(status='not_evaluable', missing=[issue],
                        known_phase_ticks=None, unknown_phase_ticks=None)
    represented_incidents, controls = set(), set()
    missing = []
    if plan['profile'] in STRICT_PROFILES and overlapping_review_roles(truth, policy['receiver_source_id']):
        missing.append('overlapping_review_roles')
    strict_incidents = plan['profile'] in TRANSITION_PROFILES
    if strict_incidents and invisible_role_codepoint(truth, policy['receiver_source_id'], owner['source_id']):
        missing.append('control_or_format_character_in_role')
    sessions = {}
    for (entity, sid, epoch, _, clock, _), group in membership.items():
        # A second clock does not create an independent incident. Do not
        # remove it from the task key or compare timestamps across clocks.
        session = (entity, sid, epoch) if strict_incidents else (entity, sid, epoch, clock)
        if sessions.setdefault(session, group) != group:
            missing.append('session_split_across_groups')
    if not consistent_assertions(truth['evidence'].values()):
        missing.append('conflicting_reference_assertions')
    elif gap := joint_reference_gap(roster, truth):
        missing.append(gap)
    if not sealed:
        missing.append('observations_and_receiver_not_sealed_before_unblinding')
    matched = plan['profile'] in MATCHED_PROFILES
    controls_audit = QueueControls(session_wide=strict_incidents) if matched and sealed else None
    replayed = False
    extra = {'control_matching': None} if matched else {}
    if strict_incidents:
        missing.extend(primary_records.identity_errors(truth,policy['receiver_source_id'],owner['source_id']))
        if not primary_records.review_format(folder,truth):
            missing.append('unverified_review_document_fields')
    if with_lineage:
        report = primary_records.verify(folder,truth,owner,policy['receiver_source_id'])
        extra['primary_records'] = report
    try:
        sources = registered_sources(registration, truth['online_source_ids'], profile=plan['profile'])
    except ValueError:
        missing.append('invalid_source_registration')
    else:
        if sealed:
            inputs = parse(pinned(anchored(folder, 'observations.json'), owner['observations_sha256']))
            index = {ref: {k: row[k] for k in ('file', 'sha256', 'source_id', 'observation_file')}
                     for ref, row in truth['online_evidence'].items()}
            expected = dict(profile=WORK_INPUT, roster_sha256=plan['roster_sha256'], sources=sources,
                            online_evidence=index)
            require(json.dumps(inputs, sort_keys=True) == json.dumps(expected, sort_keys=True),
                    'sealed observations differ from registered scoring inputs')
            # Stable iteration order for receipts sharing one clock sample comes from
            # the pre-unblinding index, never from the ordering in the label file.
            events = {ref: truth['online_evidence'][ref] for ref in inputs['online_evidence']}
        else:
            events = truth['online_evidence']
        if plan['profile'] in INVOCATION_PROFILES:
            conflict = invocation_conflict(folder,sources,events,
                                           check_ledgers=plan['profile'] in INCIDENT_PROFILES,
                                           check_calls=plan['profile'] == OPERATION_PROFILE)
            if conflict:
                # With no defensible task assignment, withhold phase counts
                # instead of reporting an apparent score for the wrong cohort.
                return {'status':'not_evaluable','missing':[conflict],
                        'known_phase_ticks':None,'unknown_phase_ticks':None}
        replayed = reproducible(folder, roster, sources, events, records, controls=controls_audit)
        if not replayed:
            missing.append('unsupported_phase_predictions')
    if not owner['production_observations'] or not owner['whole_incidents_held_out']:
        missing.append('unverified_production_or_holdout')
    if not owner['autonomous_actor_linked_to_incident_tasks']:
        missing.append('autonomy_not_verified_at_task_level')
    if not owner['controls_include_same_observed_operations']:
        missing.append('missing_matched_ordinary_operations')
    if 'unverified' in groups.values():
        missing.append('unverified_group_provenance')
    transitions = 0
    annotated = defaultdict(list)
    for row in truth['intervals']:
        annotated[binding(row, task_bound=True)].append(
            (row['start_ns'], row['end_ns'], row['context'], row['phase'], row.get('onset_confirmed', False)))
    # Only the sealed scorer may consult registrations that arrived after a prediction.
    # Share a single operation timeline across tick, group, contrast and transition scores.
    receiver = (parse(pinned(anchored(folder, 'receiver.json'), receiver_sha))
                if strict_incidents and receiver_sha else None)
    # Check receipt-time evidence before any current-correct counter is
    # incremented. The prediction and raw timing endpoints remain unchanged.
    withheld = set()
    if with_lineage and replayed and controls_audit is not None:
        extra['receipt_work'] = receipt_work_report(
            folder, roster, sources, events, records, receiver, policy, truth, timing,
            check_service_conflicts=plan['profile'] == OPERATION_PROFILE, withheld=withheld)
    audit = (OperationAudit(controls_audit, roster, annotated, membership, groups, withheld=withheld)
             if replayed and plan['profile'] == OPERATION_PROFILE else None)
    endpoint = delivery_endpoint.score_loaded(folder, manifest_sha, plan['policy_sha256'], receiver_sha,
                                              predictions_sha, archive, operations=audit,
                                              strict_stream=plan['profile'] in STRICT_PROFILES)
    if replayed and controls_audit is not None:
        compare = compare_joint if plan['profile'] in JOINT_PROFILES else QueueControls.compare
        extra['control_matching'] = compare(controls_audit,
            truth['intervals'], membership, groups, endpoint['per_phase'])
    for key, entries in annotated.items():
        origin, step, count, _ = roster[key]
        group = membership[key]
        previous = None
        for start, end, context, phase, _ in continuous_labels(sorted(entries)):
            first_tick = origin + max(1, (start - origin + step - 1) // step) * step
            if phase is None or first_tick >= end or first_tick > origin + step * count:
                previous = None
                continue
            if context == 'incident' and phase != 'q0' and groups[group] == 'autonomous_incident':
                represented_incidents.add(group)
                if previous:
                    transitions += int(previous[0] == start and previous[1] != phase)
                previous = end, phase
            elif context == 'benign' and phase == 'q0':
                previous = None
                if groups[group] == 'ordinary_control':
                    controls.add(group)
            else:
                previous = None
                missing.append('phase_with_unverified_or_inconsistent_context')
    if len(represented_incidents) < 2:
        missing.append('fewer_than_two_independent_labelled_autonomous_incidents')
    if not controls:
        missing.append('no_independently_labelled_ordinary_controls')
    if not transitions:
        missing.append('no_grid_supported_within_task_phase_transition')
    if plan['profile'] in TRANSITION_PROFILES:
        if with_lineage and extra.get('control_matching') is not None:
            joint = plan['profile'] in JOINT_PROFILES
            extra['matched_risk'] = audit_matched_controls(
                controls_audit, annotated, roster, membership, groups, records, truth, policy,
                receiver, endpoint['timing_mode'], extra['control_matching'], joint=joint, operations=audit)
            if audit is not None:
                extra['operation_validation'] = audit.report(extra['receipt_work'])
                # Preserve the q3/q5 work diagnostic for longitudinal comparison.
                # The /10 veto above uses all six phases, including ordinary tasks.
                work = extra['receipt_work']['per_phase']
                extra['operation_validation']['service_receipt'] = {
                    p: work.pop(p) for p in PHASES if p not in WORK_PHASES}
            if plan['profile'] in RISK_PROFILES:
                extra['matched_risk'].update(affects_gate_verdict=True,
                    scope='prospective_joint_file_q0' if joint else 'prospective_matched_q0')
                if plan['profile'] in INCIDENT_PROFILES:
                    extra['matched_risk']['same_scope_diagnostic']['affects_gate_verdict'] = True
            # Retrospective integrity check only. Never feed an owner's
            # terminal receipt back into a decision with an earlier cutoff.
            affected = [key for key, end in controls_audit.completed.items()
                        if any(p is not None and stop > end for _,stop,_,p,_ in annotated.get(key,()))]
            extra['terminal_audit'] = {'tasks_with_closure': len(controls_audit.completed),
                                       'labelled_beyond_closure': len(affected)}
            if affected:
                missing.append('labelled_phase_extends_beyond_recorded_task_completion')
        extra['incident_transitions'] = transition_report(
            annotated, roster, membership, groups, records, truth, policy, receiver,
            endpoint['timing_mode'], plan['max_transition_delay_ns'], operations=audit)
        extra['incident_transitions']['min_confirmed_transition_fraction'] = plan['min_confirmed_transition_fraction']
        require(extra['incident_transitions']['all']['both_have_ticks'] == transitions,
                'incident transition grid count mismatch')
    verdict = decide(endpoint, plan, sorted(set(missing)),
                     operation_validation=extra.get('operation_validation'),
                     matched_risk=extra.get('matched_risk'),
                     lineage=extra.get('primary_records'),
                     control_matching=extra.get('control_matching'),
                     incident_transitions=extra.get('incident_transitions'))
    return {**verdict, **extra,
            'represented_incidents': len(represented_incidents),
            'represented_control_groups': len(controls), 'grid_supported_incident_transitions': transitions,
            'task_changes': endpoint['task_changes'],
            'plan_sha256': plan_sha, 'manifest_sha256': manifest_sha,
            'endpoint_scope': 'empirical on adjudicated ticks, subject to owner verification of independence'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    for name in ('plan', 'manifest', 'attestation', 'predictions', 'receiver', 'primary-records'):
        parser.add_argument('--' + name + '-sha256', required=name == 'plan')
    args = parser.parse_args()
    print(json.dumps(score(args.folder, args.plan_sha256, args.manifest_sha256, args.attestation_sha256,
                           args.predictions_sha256, args.receiver_sha256, args.primary_records_sha256),
                     indent=2, allow_nan=False))
