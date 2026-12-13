"""Integrity and denominator tests; synthetic counts are never external validation evidence."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from . import test_task_archive as archive_fixtures
from .external_gate import OWNER_PROFILE, PHASES, PROFILE, decide, prepare, score


class ExternalGateTests(unittest.TestCase):
    def setUp(self):
        self.plan = {'profile': PROFILE, 'method_commit': '1' * 40, 'roster_sha256': '2' * 64,
                     'policy_sha256': '3' * 64, 'registration_sha256': '5' * 64,
                     'min_timely_singleton_fraction': [4, 5],
                     'max_truth_exclusion_fraction': [1, 20]}
        self.endpoint = {'all': {'known_phase_ticks': 120, 'unknown_phase_ticks': 11}, 'timing_mode': 'live',
                         'receiver_sha256': '4' * 64, 'per_group': {},
                         'per_phase': {p: {'known_phase_ticks': 20, 'combined': {
                             'receipts_known': 20, 'timely_correct_count_bounds': [16, 16],
                             'truth_exclusion_count_bounds': [1, 1]}} for p in PHASES}}

    def test_exact_thresholds_and_unknown_reference_are_retained(self):
        result = decide(self.endpoint, prepare(self.plan), [])
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertEqual((result['known_phase_ticks'], result['unknown_phase_ticks']), (120, 11))

    def test_missing_receipt_results_in_bounds_or_definite_failure(self):
        q3 = self.endpoint['per_phase']['q3']['combined']
        q3['receipts_known'] = 19
        q3['timely_correct_count_bounds'] = [15, 16]
        result = decide(self.endpoint, self.plan, [])
        self.assertEqual(result['status'], 'not_evaluable')
        self.assertIn('q3:timely_correct', result['endpoints_indeterminate_due_to_missing_receipts'])
        q3['timely_correct_count_bounds'] = [14, 15]
        self.assertEqual(decide(self.endpoint, self.plan, [])['status'], 'criteria_not_met')

    def test_missing_class_or_holdout_is_ineligible_even_with_strong_aggregate(self):
        self.assertEqual(decide(self.endpoint, self.plan, ['no_controls'])['status'], 'not_evaluable')
        self.endpoint['per_phase']['q5']['known_phase_ticks'] = 0
        self.assertIn('q5:no_known_ticks', decide(self.endpoint, self.plan, [])['missing'])
        self.endpoint['timing_mode'] = 'retrospective'
        self.assertIn('no_original_receiver_timing', decide(self.endpoint, self.plan, [])['missing'])

    def test_no_archive_means_no_external_denominator_even_if_unpinned_files_exist(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            raw = json.dumps(self.plan, sort_keys=True).encode()
            (root / 'external_plan.json').write_bytes(raw)
            (root / 'manifest.json').write_text('forbidden-unsealed-file')
            result = score(root, hashlib.sha256(raw).hexdigest())
            self.assertEqual(result['status'], 'not_evaluable')
            self.assertIsNone(result['known_phase_ticks'])
            with self.assertRaises(ValueError):
                score(root, '0' * 64)

    def test_invalid_budget_or_empty_acceptance_target_is_rejected(self):
        for changes in ({'min_timely_singleton_fraction': [False, 1]}, {'min_timely_singleton_fraction': [0, 1]},
                        {'max_truth_exclusion_fraction': [2, 1]}, {'roster_sha256': 'not-pinned'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                prepare({**self.plan, **changes})

    def test_scoped_delivery_archive_remains_ineligible_for_an_external_claim(self):
        fixture = archive_fixtures.TaskArchiveTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        manifest_pin = fixture.seal()
        groups = [dict(binding=r['binding'], task_id=r['task_id'], group_id=r['task_id']) for r in fixture.roster]
        roster_sha = fixture.pins['roster.json']
        prediction_sha = fixture.pins['predictions.jsonl']
        policy = {'profile': 'Lab02-phase-delivery-policy/2', 'deadline_ns': 1, 'max_exclusion_risk': [1, 20],
                  'receiver_source_id': 'receiver', 'layout': 'paired_envelope', 'groups': groups,
                  'roster_sha256': roster_sha}
        receiver_sha = fixture.put('receiver.json', {'profile': 'Lab02-phase-receiver/2',
                                   'source_id': 'receiver', 'receipts': fixture.receipts})
        plan = dict(self.plan, roster_sha256=roster_sha,
                    policy_sha256=fixture.put('delivery_policy.json', policy),
                    registration_sha256=fixture.put('source_registration.json', {'source': 'fixture'}))
        plan_sha = fixture.put('external_plan.json', plan)
        owner = {'profile': OWNER_PROFILE, 'source_id': 'test-owner', 'plan_sha256': plan_sha,
                 'manifest_sha256': manifest_pin, 'predictions_sha256': prediction_sha,
                 'method_commit': plan['method_commit'], 'registration_sha256': plan['registration_sha256'],
                 'plan_fixed_utc_ns': 10, 'predictions_fixed_utc_ns': 20, 'truth_unsealed_utc_ns': 30,
                 'whole_incidents_held_out': False, 'production_observations': False,
                 'autonomous_actor_linked_to_incident_tasks': False, 'controls_include_same_observed_operations': False,
                 'groups': {'first': 'unverified', 'second': 'ordinary_control'}}
        owner_sha = fixture.put('cohort_attestation.json', owner)
        result = score(fixture.root, plan_sha, manifest_pin, owner_sha, prediction_sha, receiver_sha)
        self.assertEqual((result['status'], result['known_phase_ticks'], result['represented_incidents']),
                         ('not_evaluable', 2, 0))
        self.assertEqual(result['represented_control_groups'], 1)
        self.assertEqual(result['per_phase']['q4']['combined']['timely_correct_count_bounds'], [1, 1])
        self.assertIn('unverified_production_or_holdout', result['missing'])
        regression = fixture.put('cohort_attestation.json', dict(owner, truth_unsealed_utc_ns=19))
        with self.assertRaisesRegex(ValueError, 'chronology'):
            score(fixture.root, plan_sha, manifest_pin, regression, prediction_sha, receiver_sha)
