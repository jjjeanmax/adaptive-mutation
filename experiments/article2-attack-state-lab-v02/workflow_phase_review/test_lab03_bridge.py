import copy
import json
import unittest

from .lab03_bridge import LAB03, consumer, diagnose_lab03, diagnose_task
from .relation import ABSENT, CODES, PHASES, Witness, interpret
from .task_receiver import decision_digest


class PhaseConsumerTests(unittest.TestCase):
    def test_six_candidates_and_singleton_retain_only_their_set_semantics(self):
        key = ['sample-entity', 'sample-sid', 'sample-epoch', 'sample-scope', 'clock/sample-boot']
        witness = Witness(tuple(key), 'benign_exclusive_task', 0, 100, 1, 'sample-assertion')
        for evidence, expected in (([], list(PHASES)), ([witness], ['q0'])):
            row = interpret(key, 5, dict.fromkeys(CODES, 0), dict.fromkeys(CODES, ABSENT), evidence)
            # Even a fitted pair of W probabilities cannot be substituted for a phase distribution.
            row['work_probability'] = dict.fromkeys(CODES, 0.99)
            before = copy.deepcopy(row)
            out = diagnose_lab03(row)
            self.assertEqual(row, before)
            self.assertEqual((out['phases'], out['binding'], out['tick_ns']), (expected, key, 5))
            self.assertIsNone(out['distribution'])
            self.assertIsNone(out['candidate_states'])
            self.assertFalse(out['lab03_admissible'])
            self.assertFalse(out['lab03_set_usable'])
            self.assertIn('distribution_invalid', out['hard_refusals'])
            self.assertEqual(out['policy_actions'], dict.fromkeys(consumer.POLICIES, 'a0'))
            self.assertFalse(out['automatic_defender_action_authorized'])
            self.assertEqual(out['actions_executed'], [])

    def test_absence_of_distribution_is_an_independent_hard_refusal(self):
        # Published Lab03 test fixture with valid identity, source clocks, profile and support.
        data = json.loads((LAB03 / 'config' / 'producer_record_example_v3draft2.json').read_bytes())
        self.assertTrue(data['fixture'])
        row, envelope = data['v4_row'], data['envelope']
        kw = dict(data['consumer'])
        registry = data['registry_expected_by_consumer']
        kw.update(profile=consumer.profile(max_state_age_upper_s=10, max_evidence_age_upper_s=10,
                                           tau=0.8, fixture=True, fixture_note='gate isolation regression'),
                  registry=consumer.native_bridge_v3.registry(**registry))
        kw = {k: kw[k] for k in ('received_s', 'observation_cutoff_s', 'controller_clock_domain', 'profile', 'registry')}
        self.assertTrue(consumer.adapt_v4(row, envelope, **kw)['gate']['admissible'])
        row['distribution'] = envelope['state_distribution'] = envelope['prediction_binding']['distribution'] = None
        record = consumer.adapt_v4(row, envelope, **kw)
        self.assertEqual(record['gate']['hard_refusals'], ['distribution_invalid'])
        self.assertFalse(record['gate']['admissible'])
        self.assertFalse(record['set_usable'])


class TaskBridgeTests(unittest.TestCase):
    def setUp(self):
        from .test_external_gate import ExternalCohortTests
        fixture = ExternalCohortTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.enroll('task', 'session', PHASES)
        self.enrollment = fixture.roster[0]
        self.rows, self.receipts = fixture.rows, fixture.receipts

    def inspect(self, i, **changes):
        options = dict(enrollment=self.enrollment, receipt=self.receipts[i], now_ns=self.rows[i]['tick_ns'])
        return diagnose_task(self.rows[i], **{**options, **changes})

    def test_native_task_rows_and_six_state_activity_keep_v4_meaning(self):
        table = consumer.hypotheses_v3
        for i, phase in enumerate(PHASES):
            without = diagnose_lab03(self.rows[i])
            self.assertIsNone(without['received_ns'])
            self.assertIsNone(without['diagnostic_states'])
            out = self.inspect(i)
            self.assertEqual((out['phases'], out['diagnostic_states'], out['task_id']), ([phase], [phase], 'task'))
            self.assertIsNone(out['distribution'])
            self.assertFalse(out['automatic_defender_action_authorized'])
            self.assertFalse(out['lab03_set_usable'])
            self.assertEqual(out['actions_executed'], [])
            scope = out['binding'][3]
            hs = [dict(kind=kind, used=False, resource_id=scope) for kind in ('acquire', 'use')]
            active = table.activity(out['diagnostic_states'], {'targets': [scope]})
            self.assertEqual([active(h, hs) for h in hs],
                             [phase in ('q1', 'q2', 'q3', 'q4'), phase in ('q4', 'q5')])

    def test_unrelated_task_clock_grid_or_phase_cannot_borrow_a_receipt(self):
        for change in (dict(task_id='parallel'), dict(receiver_clock_domain='foreign'), dict(tick_ns=31),
                       dict(observed_phase_sets={}), dict(received_ns=29)):
            with self.assertRaises(ValueError):
                self.inspect(2, receipt=dict(self.receipts[2], **change))
        with self.assertRaises(ValueError):
            self.inspect(2, enrollment=dict(self.enrollment, origin_ns=1))
        with self.assertRaises(ValueError):
            diagnose_lab03(dict(self.rows[2], ontology='r04'))

    def test_closed_faulty_or_unmatched_work_never_becomes_a_usable_phase(self):
        original = self.rows[5]
        for change in (dict(input_error='bad'), dict(task_applicability='closed'), dict(work_evidence_ids=[]),
                       dict(work_at_snapshot=self.rows[3]['work_at_snapshot']), dict(snapshot_ns=60)):
            self.rows[5] = dict(original, **change)
            self.assertIsNone(self.inspect(5)['diagnostic_states'])
        unknown = list(PHASES)
        self.rows[5] = dict(original, phases=unknown, context_only_phases=unknown, valid_until_ns=None)
        self.receipts[5]['observed_phase_sets'] = dict(context=unknown, combined=unknown)
        out = self.inspect(5)
        self.assertEqual(out['phases'], unknown)
        self.assertIsNone(out['diagnostic_states'])

    def test_expiry_and_next_tick_are_exclusive(self):
        expiry = self.rows[3]['valid_until_ns']
        self.assertEqual(self.inspect(3, now_ns=expiry-1)['diagnostic_states'], ['q3'])
        self.assertIsNone(self.inspect(3, now_ns=expiry)['diagnostic_states'])
        self.rows[3]['valid_until_ns'] = 51
        self.assertIsNone(self.inspect(3, now_ns=50)['diagnostic_states'])

    def test_explicit_partial_registration_end_is_exclusive(self):
        registration = dict(self.enrollment, end_ns=61)
        self.assertEqual(self.inspect(5, enrollment=registration, now_ns=60)['diagnostic_states'], ['q5'])
        self.assertIn('expired_or_unverified_lifetime',
                      self.inspect(5, enrollment=registration, now_ns=61)['blocking'])
        # A legacy registration has no explicit cap on the last tick.
        self.assertEqual(self.inspect(5, now_ns=61)['diagnostic_states'], ['q5'])

    def test_same_phase_receipt_cannot_extend_a_bound_decision(self):
        original = self.rows[3]
        receipt = dict(self.receipts[3], decision_sha256=decision_digest(original))
        self.assertEqual(self.inspect(3, receipt=receipt)['diagnostic_states'], ['q3'])
        for change in (dict(valid_until_ns=99), dict(reason='other'), dict(evidence_ids=['other'])):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'digest'):
                self.rows[3] = dict(original, **change)
                self.inspect(3, receipt=receipt)

    def test_context_and_work_require_distinct_support(self):
        self.rows[3]['work_evidence_ids'] = self.rows[3]['context_only_evidence_ids']
        self.assertIn('unsupported_work', self.inspect(3)['blocking'])
        self.rows[0]['context_only_evidence_ids'] = []
        self.assertIn('unsupported_singleton', self.inspect(0)['blocking'])


if __name__ == '__main__':
    unittest.main()
