"""Tests for identity.py: own builders, then the audited functions on a reduced grid."""
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import identity  # noqa: E402

try:
    identity.load_audited()
    AUDITED = True
except Exception:          # the audited tree is absent in a bare checkout
    AUDITED = False


class Builders(unittest.TestCase):
    def test_service_record_variants(self):
        retain = identity.service_record('local', 'store', ('content',), False, ('sample',), None, 'retain')
        find = identity.service_record('local', 'store', ('content',), False, ('sample',), None, 'find')
        plain = identity.service_record('edge', 'store', ('items',), False, ('entry',), None, 'none')
        self.assertTrue(identity.stored_flag(retain))
        self.assertFalse(identity.stored_flag(find))
        self.assertFalse(identity.stored_flag(plain))
        self.assertTrue(retain['opened'] < retain['start'] <= retain['cut'])

    def test_records_order_and_clock(self):
        service = identity.service_record('edge', 'store', ('items',), False, ('entry',), None, 'none')
        rows = identity.records('other', 'same', 'es', ('s',), service)
        self.assertEqual([r['peer'] for r in rows], ['source', 'service', 'recorder'])
        self.assertTrue(all(a['arrived'] <= b['sent'] for a, b in zip(rows, rows[1:])))
        self.assertLess(rows[-1]['arrived'], identity.TICK)
        self.assertEqual(rows[1]['reply']['answer']['history'], [['use', 'e', 200], ['advertise', 's', 200]])

    def test_closed_forms(self):
        self.assertEqual(identity.predicted_phase_action('different', 'q1', 'es'), 'aS')
        self.assertEqual(identity.predicted_phase_action('different', 'q5', 'es'), 'aE')
        self.assertEqual(identity.predicted_phase_action('different', 'q4', 'se'), 'a0')
        self.assertEqual(identity.predicted_phase_action('match', 'q5', 'es'), 'a0')
        self.assertEqual(identity.predicted_direct_action('different', ('channel',), False, 'es'), 'a0')
        self.assertEqual(identity.predicted_direct_action('different', ('content',), True, 'se'), 'aS')
        self.assertEqual(identity.predicted_direct_action('different', ('items',), False, 'se'), 'aE')
        self.assertEqual(identity.predicted_direct_action('absent', ('items',), False, 'se'), 'a0')


@unittest.skipUnless(AUDITED, 'audited modules are not importable')
class AuditedFunctions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = identity.enumerate_domain(
            seeds=(0, 5), zones=('edge', 'store', 'other', 'local'), fields_grid=(('items',), ('channel',), ('content',)),
            entries_grid=(None, ('entry',), ('sample',)), access_grid=(None,), secondary_grid=('none', 'find', 'retain', 'unused'))

    def test_identical_where_the_estimator_answers(self):
        a = self.d['pair_phase_vs_direct_rule']
        self.assertGreater(a['estimator_valid/same'], 0)
        self.assertNotIn('estimator_valid/different', a)
        self.assertNotIn('estimator_valid/different', self.d['pair_linked_vs_forecast_rule'])
        c = self.d['conditions']
        for key in ('channel_iff_q4', 'stored_iff_q5', 'phase_closed_form', 'direct_closed_form', 'linked_closed_form'):
            self.assertEqual(c[key], c['checked'], key)
        self.assertEqual(c['seed_same'], c['seed_checks'])
        self.assertEqual(c['linked_label_same'], c['linked_label_checks'])

    def test_counterexamples_exist_where_the_estimator_abstains(self):
        self.assertGreater(self.d['pair_phase_vs_direct_rule']['estimator_abstains/different'], 0)
        rows = self.d['differences_phase_vs_direct_rule']
        self.assertTrue(all(r['phase_policy'] == 'a0' and r['direct_rule'] in ('aE', 'aS') for r in rows))
        self.assertTrue(all(r['state'] == 'different' for r in rows))

    def test_series_plans_stay_inside_the_valid_domain(self):
        for name, n in (('contrast26', 960), ('reservation', 800)):
            r = identity.replay(identity.ROOT, name)
            self.assertEqual((r['inputs'], r['estimator_valid'], r['phase_equals_direct_rule'],
                              r['linked_equals_forecast_rule']), (n, n, n, n), name)

    def test_stored_replay_equals_a_fresh_run(self):
        """The whole grid takes about a minute (python -B identity.py --write); here the replay and the totals."""
        import json
        stored = json.loads((identity.HERE / 'identity.json').read_text(encoding='utf-8'))
        for name in ('contrast26', 'reservation'):
            self.assertEqual(json.loads(json.dumps(identity.replay(identity.ROOT, name))), stored['replay'][name], name)
        d = stored['domain']
        self.assertEqual(d['totals'], dict(inputs=414720, accepted_by_input_check=414720, estimator_valid=1080,
                                           estimator_abstains=413640))
        self.assertEqual(d['pair_phase_vs_direct_rule'], {'estimator_valid/same': 1080,
                                                          'estimator_abstains/same': 358500,
                                                          'estimator_abstains/different': 55140})
        self.assertEqual(d['pair_linked_vs_forecast_rule'], {'estimator_valid/same': 1080,
                                                             'estimator_abstains/same': 367680,
                                                             'estimator_abstains/different': 45960})
        # the seed check covers the rule with the phase only; the label check cannot fail by construction
        self.assertEqual((d['conditions']['seed_checks'], d['conditions']['seed_same']), (720, 720))
        self.assertEqual((d['conditions']['linked_label_checks'], d['conditions']['linked_label_same']), (900, 900))
        self.assertEqual(len(d['valid_service_classes']), 18)
        self.assertEqual((stored['valid_semantic_cells'], stored['replay']['contrast26']['semantic_cells']), (120, 100))


if __name__ == '__main__':
    unittest.main()
