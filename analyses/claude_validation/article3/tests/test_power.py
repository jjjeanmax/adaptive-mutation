"""Tests for power.py."""
from fractions import Fraction
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import power  # noqa: E402


class Power(unittest.TestCase):
    def test_critical_values(self):
        self.assertIsNone(power.critical(5))          # 1/32 > 0.025
        self.assertEqual(power.critical(6), 6)        # 1/64
        self.assertEqual(power.critical(10), 9)       # 11/1024 <= 0.025 < 56/1024
        self.assertIsNone(power.critical(0))

    def test_float_code_equals_exact_fractions(self):
        for n, b, w in ((12, Fraction(3, 10), Fraction(1, 20)), (20, Fraction(1, 5), Fraction(1, 10)),
                        (9, Fraction(1, 2), Fraction(0))):
            self.assertAlmostEqual(power.power(n, float(b), float(w)), float(power.power_fraction(n, b, w)), places=10)

    def test_values_published_in_goal_contrast(self):
        for (b, w, n), value in {(0.30, 0.05, 36): 0.679458, (0.30, 0.05, 60): 0.918666,
                                 (0.35, 0.10, 72): 0.877251, (0.15, 0.05, 36): 0.143486}.items():
            self.assertAlmostEqual(power.power(n, b, w), value, places=6)

    def test_no_discordance_means_no_power(self):
        self.assertEqual(power.power(960, 0.0, 0.0), 0.0)

    def test_level_is_respected_under_the_null(self):
        self.assertLessEqual(power.power(200, 0.1, 0.1), 0.025)

    def test_invalid_probabilities(self):
        with self.assertRaises(ValueError):
            power.power(10, 0.7, 0.4)
        with self.assertRaises(ValueError):
            power.power(10, -0.1, 0.1)

    def test_smallest_n_is_stable(self):
        n = power.smallest_n(0.30, 0.05, 0.80)
        self.assertEqual(n, 45)
        self.assertTrue(all(power.power(m, 0.30, 0.05) >= 0.80 for m in range(n, n + 12)))
        self.assertLess(power.power(n - 1, 0.30, 0.05), 0.80)

    def test_zero_discordance(self):
        self.assertAlmostEqual(power.zero_discordance_bound(160), 0.018549, places=6)
        self.assertEqual(power.blocks_for_bound(0.05), 59)
        self.assertLess(power.zero_discordance_bound(power.blocks_for_bound(0.02)), 0.02)

    def test_equal_price_models(self):
        m = power.mismatch_coin(80, 20, 60, 20, 0.8)
        self.assertEqual((m['expected_changes'], m['expected_extra_not_reached'], m['expected_routine_lost']),
                         (80.0, 24.0, 8.0))
        r = power.random_equal_price(160, 140, 0.25)
        self.assertEqual((r['expected_changes'], r['expected_extra_not_reached']), (80.0, 17.5))
        self.assertAlmostEqual(r['expected_favourable_blocks'], 15.3125)

    def test_rules_without_phase_on_both_layouts(self):
        r = power.rules_without_phase()
        c, v = r['contrast26'], r['reservation']
        self.assertEqual((c['equal_expected_price']['expected_changes'], c['equal_expected_price']['expected_extra_not_reached'],
                          c['equal_expected_price']['expected_routine_lost']), (80.0, 24.0, 8.0))
        self.assertEqual((v['equal_expected_price']['expected_changes'], v['equal_expected_price']['expected_extra_not_reached'],
                          v['equal_expected_price']['expected_routine_lost']), (40.0, 12.0, 4.0))
        self.assertEqual((c['every_mismatch']['expected_changes'], c['every_mismatch']['expected_extra_not_reached'],
                          c['every_mismatch']['expected_routine_lost']), (100.0, 30.0, 10.0))
        self.assertEqual((v['every_mismatch']['expected_changes'], v['every_mismatch']['expected_extra_not_reached'],
                          v['every_mismatch']['expected_routine_lost']), (50.0, 15.0, 5.0))
        for row in (c, v):          # per applied change the expectation does not depend on the thinning
            self.assertEqual((row['extra_not_reached_per_change'], row['routine_lost_per_change']), ('3/10', '1/10'))
            self.assertEqual(row['act_probability_for_equal_price'], '4/5')
        self.assertAlmostEqual(c['probability_of_exactly_the_expected_extra_count'], 0.104669, places=6)
        self.assertAlmostEqual(power.binomial_pmf(4, 2, 0.5), 0.375)

    def test_layout_constants_equal_the_recount(self):
        path = power.HERE / 'recount.json'
        if not path.is_file():
            self.skipTest('recount.json is not available')
        series = json.loads(path.read_text(encoding='utf-8'))['series']
        for name, lay in power.LAYOUT.items():
            for policy, row in series[name]['order_mismatch'].items():
                self.assertEqual((row['extra'], row['routine'], row['extra_with_kept_coordinate'],
                                  row['routine_with_kept_coordinate']),
                                 (lay['extra_mismatch'], lay['routine_mismatch'], lay['extra_kept'], lay['routine_kept']),
                                 (name, policy))
            applied = series[name]['policies']['phase']['applied']
            self.assertEqual(sum(n for action, n in applied.items() if action != 'a0'), lay['changes'], name)

    def test_stored_json_equals_the_code(self):
        """The whole table takes about 1.5 min (python -B power.py --write); here the cheap parts and three cells."""
        stored = json.loads((power.HERE / 'power.json').read_text(encoding='utf-8'))
        self.assertEqual(stored['rules_without_phase'], json.loads(json.dumps(power.rules_without_phase())))
        self.assertEqual(stored['assumptions_of_rules_without_phase'], list(power.ASSUMPTIONS))
        self.assertEqual(stored['random_equal_price_contrast26'], power.random_equal_price(160, 140, 80 / 320))
        self.assertEqual(stored['mismatch_coin_equal_price_contrast26'], power.mismatch_coin(80, 20, 60, 20, 80 / 100))
        self.assertIn('future collection only', stored['table_scope'])
        rows = {(r['b'], r['w']): r for r in stored['table']}
        self.assertEqual(len(rows), len(power.SCENARIOS))
        for (b, w), n in (((0.05, 0.0), 160), ((0.3, 0.05), 60), ((0.02, 0.0), 480)):
            self.assertEqual(rows[b, w]['power'][str(n)], round(power.power(n, b, w), 6))
        self.assertEqual(rows[0.3, 0.05]['n_for_0_80'], power.smallest_n(0.30, 0.05, 0.80))


if __name__ == '__main__':
    unittest.main()
