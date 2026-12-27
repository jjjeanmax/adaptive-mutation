"""Synthetic clocks and identities only. No external files or hardware."""
from copy import deepcopy
import json
import unittest

import judge241 as j
from test_judge240 import series


def sample(count=1, u=1):
    plan, ans, ref, apps = series(count, u)
    limits = {}
    for forecast, use in zip(ans, apps, strict=True):
        forecast['at'] += 5
        use.update(emitted=forecast['at'] + 5)
        for k in ('task', 'version', 'attempt'):
            use[k] = forecast[k]
        limits[use['session'], use['token']] = use['used'] + 10
    return plan, ans, ref, apps, limits


def grade(data):
    return j.audit(*data[:4], valid_until=data[4])


class ClockChecks(unittest.TestCase):
    def test_strict_success_and_no_disclosure(self):
        data = sample()
        initial = deepcopy(data)
        out = grade(data)
        self.assertEqual(data, initial)
        self.assertTrue(out['autonomous_thresholds_met'])
        self.assertIsNone(out['corporate_validation'])
        self.assertEqual(out['total']['timely_linked_right'], 6)
        self.assertEqual(out['first_attempts']['timely_linked_right'], 6)
        self.assertEqual(out['autonomous_transitions']['both_timely_linked_right'], 5)
        self.assertEqual(out['chronology']['total']['admitted'], 6)
        self.assertEqual(out['linked_delay_ns']['minimum'], 40)
        self.assertNotIn('.opaque', json.dumps(out))
        for rows in (data[1], data[3], *data[2].values()):
            rows.reverse()
        self.assertEqual(grade(data), out)

    def test_clock_equalities_and_margin_are_not_proof(self):
        for which, reason in [('at', 'snapshot_order_unproven'),
                              ('emitted', 'emission_order_unproven'),
                              ('received', 'receipt_order_unproven'),
                              ('used', 'use_order_unproven')]:
            for delta in (0, 2):
                with self.subTest(field=which, gap=delta):
                    data = sample()
                    op, ans, use = data[2]['operations'][1], data[1][1], data[3][1]
                    if which == 'at':
                        ans['at'] = op['at'] + delta
                    else:
                        use[which] = dict(emitted=ans['at'], received=use['emitted'],
                                          used=use['received'])[which]+delta
                    out = grade(data)
                    self.assertFalse(out['autonomous_thresholds_met'])
                    self.assertEqual(out['chronology']['phases']['q1'][reason], 1)
                    self.assertEqual(out['pairs']['both_timely_linked_right'], 0)
                    self.assertEqual(out['first_attempts']['timely_linked_right'], 5)
                    self.assertEqual(out['autonomous_edges']['q0->q1']['first_timely_linked_right'], 0)
                    self.assertEqual(out['autonomous_edges']['q1->q2']['both_timely_linked_right'], 0)

    def test_budget_not_restarted_at_snapshot(self):
        data = sample()
        row, use = data[2]['operations'][0], data[3][0]
        use['used'] = row['at'] + j.base.LIMIT_NS - 2
        data[4][use['session'],use['token']] = use['used'] + 10
        out = grade(data)
        self.assertEqual(out['chronology']['total']['request_deadline'], 1)
        self.assertEqual(out['total']['timely_right'], 5)
        use['used'] -= 1
        self.assertEqual(grade(data)['total']['timely_right'], 6)
        self.assertEqual(grade(data)['first_attempts']['timely_linked_right'], 5)

    def test_independent_lifetime_and_end_checks(self):
        data = sample()
        op, use, start = data[2]['operations'][0], data[3][0], data[2]['starts'][0]
        op['end'] = start['end'] = use['used'] - 2
        out = grade(data)
        self.assertEqual(out['end_checks']['any_proven_at_or_after'], 1)
        self.assertEqual(out['end_checks']['missing_application'], 0)
        self.assertEqual(out['chronology']['total']['attempt_deadline'], 1)
        self.assertEqual(out['chronology']['total']['operation_deadline'], 1)
        self.assertEqual(out['total']['timely_linked_right'], 5)
        self.assertEqual(out['chronology']['total']['no_application'], 0)
        data = sample()
        limit = data[4]
        key = next(iter(limit))
        limit[key] = data[3][0]['used'] + 2
        self.assertEqual(grade(data)['chronology']['total']['expired_binding'], 1)
        del limit[key]
        self.assertEqual(grade(data)['chronology']['total']['missing_validity'], 1)
        self.assertEqual(grade(data)['total']['timely_linked_right'], 5)
        self.assertIsNone(j.audit(*data[:4])['numeric_thresholds_met'])

    def test_application_owner_binding_mask_and_signature(self):
        for k, value in [('task', 'other'), ('attempt', 'other'), ('version', 2), ('main', 63)]:
            data = sample()
            data[3][1][k] = value
            out = grade(data)
            reason = 'application_mask_mismatch' if k == 'main' else 'application_owner_mismatch'
            self.assertEqual(out['chronology']['total'][reason], 1)
            self.assertFalse(out['numeric_thresholds_met'])
            self.assertFalse(out['autonomous_thresholds_met'])
        data = sample()
        data[1][0]['attempt'] = 'other'
        data[1][1]['service'] += 1
        out = grade(data)
        self.assertEqual(out['chronology']['total']['forecast_owner_mismatch'], 1)
        self.assertEqual(out['chronology']['total']['signature_mismatch'], 1)
        self.assertEqual(out['total']['timely_linked_right'], 4)

    def test_wrong_window_and_late_errors_are_retained(self):
        data = sample(count=5)
        pred = data[1][0]
        pred['at'] += 2_000_000_000
        out = grade(data)
        self.assertEqual(out['chronology']['total']['snapshot_window_mismatch'], 1)
        self.assertEqual(out['total']['right'], 29)
        self.assertEqual(out['total']['n'], 30)
        self.assertTrue(out['autonomous_thresholds_met'])
        pred.update(main=2)
        out = grade(data)
        self.assertEqual(out['autonomous_phases']['q0']['excluded_for_threshold'], 1)
        self.assertFalse(out['autonomous_thresholds_met'])
        self.assertFalse(out['numeric_thresholds_met'])
        self.assertFalse(out['mask_thresholds_met'])

    def test_missing_answer_keeps_first_and_reference_denominators(self):
        data = sample(count=2)
        pred = data[1].pop(0)
        data[4].pop((pred['session'], pred['token']))
        data[3].pop(1)
        out = grade(data)
        self.assertEqual(out['total']['n'], 12)
        self.assertEqual(out['chronology']['total']['missing_forecast'], 1)
        self.assertEqual(out['chronology']['total']['no_application'], 1)
        self.assertEqual(out['first_attempts']['timely_linked_right'], 5)
        self.assertEqual(out['total']['timely_linked_right'], 10)

    def test_projected_clock_tie_allowed_only_for_replay(self):
        plan, pred, ref, apps = series(u=1)
        plan['clock'] = 'replay'
        out = j.audit(plan, pred, ref, [])
        self.assertEqual(out['first_attempts']['linked_right'], 6)
        self.assertIsNone(out['total']['timely_linked_right'])
        self.assertIsNone(out['chronology']['total']['admitted'])
        self.assertIsNone(out['autonomous_thresholds_met'])
        with self.assertRaises(ValueError):
            j.audit(plan, pred, ref, apps)
        pred[0]['at'] -= 1
        self.assertEqual(j.audit(plan, pred, ref, [])['total']['right'], 5)

    def test_reject_bad_schema_duplicates_or_stray_keys(self):
        for change in (
                lambda p, a, r, u, v: a[0].update(session='elsewhere'),
                lambda p, a, r, u, v: u[0].update(token='elsewhere'),
                lambda p, a, r, u, v: u.append(u[0]),
                lambda p, a, r, u, v: a.append(a[0]),
                lambda p, a, r, u, v: u[0].pop('emitted'),
                lambda p, a, r, u, v: u[0].update(emitted=True),
                lambda p, a, r, u, v: u[0].update(attempt=None),
                lambda p, a, r, u, v: u[0].update(extra=1),
                lambda p, a, r, u, v: v.update({('unknown', 'key'): 100}),
        ):
            data = sample()
            change(*data)
            with self.assertRaises(ValueError):
                grade(data)


if __name__ == '__main__':
    unittest.main()
