"""Predeclared descriptive endpoints for a held-out, owner-attested corporate phase cohort."""
import argparse
import json
from pathlib import Path

from . import delivery_endpoint
from .evaluate import (PHASES, TASK_PROFILE, anchored, binding, natural, parse, pinned, require,
                       roster_index)


PROFILE = 'Lab02-prospective-external-phase-test/1'
OWNER_PROFILE = 'Lab02-external-holdout-attestation/1'
ARM = 'combined'


def digest(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def prepare(plan):
    fields = {'profile', 'method_commit', 'roster_sha256', 'policy_sha256', 'registration_sha256',
              'min_timely_singleton_fraction', 'max_truth_exclusion_fraction'}
    require(isinstance(plan, dict) and set(plan) == fields and plan['profile'] == PROFILE, 'invalid test plan')
    commit = plan['method_commit']
    require(isinstance(commit, str) and len(commit) == 40 and all(c in '0123456789abcdef' for c in commit),
            'method revision must be pinned')
    require(all(digest(plan[k]) for k in ('roster_sha256', 'policy_sha256', 'registration_sha256')),
            'invalid enrollment, source registration or policy pin')
    for name in ('min_timely_singleton_fraction', 'max_truth_exclusion_fraction'):
        value = plan[name]
        require(isinstance(value, list) and len(value) == 2 and all(natural(x) for x in value) and
                0 <= value[0] <= value[1] and value[1] > 0, 'expected a rational criterion')
    require(plan['min_timely_singleton_fraction'][0] > 0, 'a zero timely success target tests nothing')
    return plan


def matches_fraction(count, n, fraction, *, minimum):
    left, right = count * fraction[1], n * fraction[0]
    return left >= right if minimum else left <= right


def decide(endpoint, plan, missing):
    """Use exact count bounds, preserving unresolved deliveries and the size of the unlabelled region."""
    reasons = list(missing)
    failed, unresolved = [], []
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
            ('timely_correct', plan['min_timely_singleton_fraction'], True),
            ('truth_exclusion', plan['max_truth_exclusion_fraction'], False),
        ):
            lo, hi = arm[metric + '_count_bounds']
            worst, best = (lo, hi) if minimum else (hi, lo)
            if not matches_fraction(best, n, boundary, minimum=minimum):
                failed.append(phase + ':' + metric)
            elif not matches_fraction(worst, n, boundary, minimum=minimum):
                unresolved.append(phase + ':' + metric)
    if reasons:
        status = 'not_evaluable'
    elif failed:
        status = 'criteria_not_met'
    elif unresolved:
        status = 'not_evaluable'
    else:
        status = 'observed_cohort_meets_criteria'
    return {'status': status, 'missing': reasons, 'failed_observed_endpoints': failed,
            'endpoints_indeterminate_due_to_missing_receipts': unresolved,
            'known_phase_ticks': known, 'unknown_phase_ticks': unknown,
            'per_phase': endpoint['per_phase'], 'per_group': endpoint['per_group']}


def score(folder, plan_sha, manifest_sha=None, attestation_sha=None, predictions_sha=None, receiver_sha=None):
    """Pins supplied independently by the holder are trust inputs, never discovered in the archive."""
    folder = Path(folder).resolve(strict=True)
    plan = prepare(parse(pinned(anchored(folder, 'external_plan.json'), plan_sha)))
    if not all((manifest_sha, attestation_sha, predictions_sha)):
        return {'status': 'not_evaluable', 'missing': ['externally_sealed_archive_and_owner_attestation_required'],
                'known_phase_ticks': None, 'unknown_phase_ticks': None}
    owner = parse(pinned(anchored(folder, 'cohort_attestation.json'), attestation_sha))
    fields = {'profile', 'source_id', 'plan_sha256', 'manifest_sha256', 'predictions_sha256',
              'method_commit', 'plan_fixed_utc_ns', 'predictions_fixed_utc_ns', 'truth_unsealed_utc_ns',
              'whole_incidents_held_out', 'production_observations', 'registration_sha256', 'groups',
              'autonomous_actor_linked_to_incident_tasks', 'controls_include_same_observed_operations'}
    require(isinstance(owner, dict) and set(owner) == fields and owner['profile'] == OWNER_PROFILE,
            'invalid independent cohort attestation')
    require(isinstance(owner['source_id'], str) and owner['source_id'].strip() and
            owner['plan_sha256'] == plan_sha and owner['manifest_sha256'] == manifest_sha and
            owner['predictions_sha256'] == predictions_sha and owner['method_commit'] == plan['method_commit']
            and owner['registration_sha256'] == plan['registration_sha256'],
            'owner pins disagree with the predeclared study')
    pinned(anchored(folder, 'source_registration.json'), plan['registration_sha256'])
    times = [owner[k] for k in ('plan_fixed_utc_ns', 'predictions_fixed_utc_ns', 'truth_unsealed_utc_ns')]
    require(all(natural(t) for t in times) and times[0] < times[1] < times[2], 'invalid holdout chronology')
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
    endpoint = delivery_endpoint.score(folder, manifest_sha, plan['policy_sha256'], receiver_sha, predictions_sha)
    truth = parse(pinned(anchored(folder, 'truth.json'), manifest['files_sha256']['truth.json']))
    roster = roster_index(parse(pinned(anchored(folder, 'roster.json'), plan['roster_sha256'])), task_bound=True)
    membership = {binding(row, task_bound=True): row['group_id'] for row in policy['groups']}
    represented_incidents, controls = set(), set()
    missing = []
    if not owner['production_observations'] or not owner['whole_incidents_held_out']:
        missing.append('unverified_production_or_holdout')
    if not owner['autonomous_actor_linked_to_incident_tasks']:
        missing.append('autonomy_not_verified_at_task_level')
    if not owner['controls_include_same_observed_operations']:
        missing.append('missing_matched_ordinary_operations')
    if 'unverified' in groups.values():
        missing.append('unverified_group_provenance')
    preceding, transitions = {}, 0
    for row in sorted(truth['intervals'], key=lambda x: x['start_ns']):
        phase, context = row['phase'], row['context']
        if phase is None:
            continue
        key = binding(row, task_bound=True)
        origin, step, count, _ = roster[key]
        first_tick = origin + max(1, (row['start_ns'] - origin + step - 1) // step) * step
        if first_tick >= row['end_ns'] or first_tick > origin + step * count:
            continue
        group = membership[key]
        if context == 'incident' and phase != 'q0' and groups[group] == 'autonomous_incident':
            represented_incidents.add(group)
            if key in preceding:
                previous_end, previous_phase = preceding[key]
                transitions += int(previous_end == row['start_ns'] and previous_phase != phase)
            preceding[key] = row['end_ns'], phase
        elif context == 'benign' and phase == 'q0':
            if groups[group] == 'ordinary_control':
                controls.add(group)
        else:
            missing.append('phase_with_unverified_or_inconsistent_context')
    if len(represented_incidents) < 2:
        missing.append('fewer_than_two_independent_labelled_autonomous_incidents')
    if not controls:
        missing.append('no_independently_labelled_ordinary_controls')
    if not transitions:
        missing.append('no_grid_supported_within_task_phase_transition')
    return {**decide(endpoint, plan, sorted(set(missing))), 'represented_incidents': len(represented_incidents),
            'represented_control_groups': len(controls), 'grid_supported_incident_transitions': transitions,
            'plan_sha256': plan_sha, 'manifest_sha256': manifest_sha,
            'endpoint_scope': 'empirical on independently labelled ticks of this enrolled cohort'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    for name in ('plan', 'manifest', 'attestation', 'predictions', 'receiver'):
        parser.add_argument('--' + name + '-sha256', required=name == 'plan')
    args = parser.parse_args()
    print(json.dumps(score(args.folder, args.plan_sha256, args.manifest_sha256, args.attestation_sha256,
                           args.predictions_sha256, args.receiver_sha256), indent=2, allow_nan=False))
