"""Local synthetic rows only. Run together with test_judge239."""
from copy import deepcopy
import json
import unittest

import judge239
import judge240
from test_judge239 import sample


def series(count=1, u=0):
    plan, ans, ref, apps = sample(count, u)
    ref['starts'] = []
    for i, span in enumerate(ref['intervals']):
        span['autonomous'] = i != 0
        attempt = f'run.opaque.{i}'
        start = {k: span[k] for k in ('session', 'task', 'version', 'begin', 'end')}
        ref['starts'].append(dict(start, attempt=attempt))
        for j in range(i * count, (i + 1) * count):
            ref['operations'][j]['attempt'] = ans[j]['attempt'] = attempt
    return plan, ans, ref, apps


def run(data):
    limits = {(op['session'], op['token']): op['at'] + 700_000_000
              for op in data[2]['operations']}
    return judge240.audit(*data, valid_until=limits)


class TestAttempts(unittest.TestCase):
    def test_exact_control_no_ids_and_no_mutation(self):
        data = series()
        copy = deepcopy(data)
        out = run(data)
        self.assertEqual(copy, data)
        self.assertNotIn('.opaque', json.dumps(out))
        plan, ans, ref, apps = data
        limits = {(op['session'], op['token']): op['at'] + 700_000_000 for op in ref['operations']}
        control = judge239.audit(plan, ans, {k: v for k, v in ref.items() if k != 'starts'},
                                 apps, valid_until=limits)
        self.assertEqual(control, {k: out[k] for k in control})
        self.assertTrue(out['autonomous_thresholds_met'])
        self.assertEqual(out['autonomous_case_count'], 1)
        self.assertEqual(out['first_attempts']['timely_linked_right'], 6)
        self.assertEqual(out['autonomous_transitions']['both_timely_linked_right'], 5)
        self.assertIsNone(out['corporate_validation'])
        self.assertIsNone(out['readiness'])
        for rows in (ans, apps, *ref.values()):
            rows.reverse()
        self.assertEqual(out, run(data))

    def test_regular_and_manual_do_not_prove_autonomy(self):
        data = series()
        for span in data[2]['intervals']:
            span['autonomous'] = False
        out = run(data)
        self.assertTrue(out['numeric_thresholds_met'])
        self.assertIsNone(out['autonomous_thresholds_met'])
        self.assertEqual(out['autonomous_case_count'], 0)
        self.assertEqual(out['autonomous_phases']['q0']['n'], 1)
        self.assertEqual(out['autonomous_phases']['q1']['n'], 0)
        self.assertEqual(out['first_attempts']['eligible'], 1)
        self.assertEqual(out['autonomous_transitions']['n'], 0)

    def test_mixed_labels_prevent_claim(self):
        data = series()
        data[2]['intervals'][1]['autonomous'] = False
        out = run(data)
        self.assertIsNone(out['autonomous_thresholds_met'])
        self.assertEqual(out['attempt_coverage']['mixed_cases'], 1)
        self.assertEqual(out['autonomous_case_count'], 0)

    def test_initial_misses_are_visible_despite_80_percent(self):
        data = series(count=5)
        for i in range(0, 30, 5):
            data[1][i].update(main=63, task=None, version=None, attempt=None, binding='absent')
            data[3][i]['main'] = 63
        out = run(data)
        self.assertTrue(out['autonomous_thresholds_met'])
        self.assertEqual(out['first_attempts']['timely_linked_right'], 0)
        self.assertEqual(out['autonomous_transitions']['first_timely_linked_right'], 0)
        self.assertEqual(out['autonomous_phases']['q2']['timely_linked_right'], 4)

    def test_retry_first_request_counts_without_a_phase_change(self):
        data = series(count=2)
        _, ans, ref, apps = data
        ref['operations'][0]['end'] = 300
        ref['starts'][0]['end'] = 300
        ref['starts'].append(dict(ref['starts'][0], begin=900, end=1_000_000_000,
                                  attempt='retry'))
        ref['operations'][1]['attempt'] = 'retry'
        out = run(data)
        self.assertEqual(out['first_attempts']['n'], 7)
        self.assertEqual(out['first_attempts']['timely_linked_right'], 6)
        self.assertEqual(out['autonomous_transitions']['n'], 5)
        self.assertFalse(out['autonomous_thresholds_met'])
        ans[1]['attempt'] = 'retry'
        out = run(data)
        self.assertTrue(out['autonomous_thresholds_met'])
        self.assertEqual(out['first_attempts']['timely_linked_right'], 7)

    def test_six_manual_positions_cannot_dilute_an_autonomous_error(self):
        data = series()
        _, ans, ref, apps = data
        ans[1]['main'] = apps[1]['main'] = 63
        for i in range(6):
            ids = dict(session=f'human.{i}')
            ref['intervals'].append(dict(ref['intervals'][1], **ids, autonomous=False, case='other'))
            ref['starts'].append(dict(ref['starts'][1], **ids))
            ref['operations'].append(dict(ref['operations'][1], **ids))
            ans.append(dict(ans[1], **ids, main=2))
            apps.append(dict(apps[1], **ids, main=2))
        out = run(data)
        self.assertTrue(out['numeric_thresholds_met'])
        self.assertFalse(out['autonomous_thresholds_met'])
        self.assertEqual(out['autonomous_phases']['q1']['n'], 1)
        self.assertEqual(out['first_attempts']['outside_sample'], 6)
        self.assertEqual(out['autonomous_case_count'], 1)

    def test_attempt_clock_differs_from_request_and_phase(self):
        data = series(u=2)
        ref, apps = data[2:]
        start = ref['starts'][1]
        start['begin'] = apps[1]['used'] + 4 - 250_000_000
        out = run(data)
        self.assertTrue(out['autonomous_thresholds_met'])
        self.assertEqual(out['first_attempts']['timely_linked_right'], 5)
        self.assertEqual(out['autonomous_transitions']['first_timely_linked_right'], 5)
        start['begin'] += 1
        self.assertEqual(run(data)['first_attempts']['timely_linked_right'], 6)

    def test_phase_gap_inside_attempt_without_operations(self):
        data = series()
        ref = data[2]
        ref['intervals'][1]['end'] -= 1
        out = run(data)
        self.assertTrue(out['numeric_thresholds_met'])
        self.assertIsNone(out['autonomous_thresholds_met'])
        self.assertEqual(out['attempt_coverage']['incomplete_labels'], 1)
        self.assertEqual(out['autonomous_transitions']['n'], 4)

    def test_empty_attempt_and_empty_phase_preserve_denominators(self):
        data = series()
        ref = data[2]
        ref['starts'].append(dict(ref['starts'][0], attempt='another'))
        span = ref['intervals'][-1]
        ref['intervals'].append(dict(span, phase=3, begin=span['end'], end=span['end']+20))
        out = run(data)
        self.assertIsNone(out['autonomous_thresholds_met'])
        self.assertEqual(out['attempt_coverage']['windows_without_requests'], 1)
        self.assertEqual(out['first_attempts']['n'], 7)
        self.assertEqual(out['first_attempts']['no_requests'], 1)
        self.assertEqual(out['autonomous_transitions']['n'], 6)
        self.assertEqual(out['autonomous_transitions']['no_requests'], 1)

    def test_wrong_attempt_missing_end_and_outside(self):
        for change, indicator in ((dict(attempt='other'), 'missing_start'),
                                  (dict(end=None), 'missing_end'),
                                  (dict(begin=150), 'outside_attempt'),
                                  (dict(end=200), 'outside_attempt')):
            with self.subTest(change=change):
                data = series()
                data[2]['starts'][0].update(change)
                out = run(data)
                self.assertEqual(out['attempt_coverage'][indicator], 1)
                self.assertEqual(out['autonomous_phases']['q0']['timely_linked_right'], 0)
                self.assertIsNone(out['autonomous_thresholds_met'])

    def test_first_group_tied_by_clock_uncertainty(self):
        data = series(count=2, u=2)
        _, ans, ref, apps = data
        ans[1]['at'] = ref['operations'][1]['at'] = 104
        ans[1]['main'] = apps[1]['main'] = 63
        out = run(data)
        self.assertEqual(out['first_attempts']['competing_first'], 1)
        self.assertEqual(out['first_attempts']['linked_right'], 5)
        self.assertFalse(out['autonomous_thresholds_met'])

    def test_uncertain_start_and_both_end_clocks(self):
        data = series(u=2)
        _, _, ref, apps = data
        ref['starts'][0]['begin'] = 96
        ref['starts'][1]['end'] = ref['operations'][1]['end'] + 3
        self.assertEqual(run(data)['attempt_coverage']['attempt_boundary'], 2)
        ref['starts'][1]['end'] += 1
        self.assertEqual(run(data)['attempt_coverage']['attempt_boundary'], 1)
        ref['operations'][2]['end'] = ref['starts'][2]['end'] = apps[2]['used']
        ref['operations'][3]['end'] = ref['starts'][3]['end'] = apps[3]['used'] - 4
        out = run(data)
        ends = out['end_checks']
        self.assertEqual(ends['any_at_or_after'], 2)
        self.assertEqual(ends['any_proven_at_or_after'], 1)
        self.assertEqual(ends['attempt']['uncertain'], 1)
        self.assertEqual(ends['operation']['proven_at_or_after'], 1)
        self.assertEqual(out['autonomous_phases']['q2']['timely_linked_right'], 0)

    def test_no_lifetime_or_replay_no_timing_claim(self):
        data = series()
        out = judge240.audit(*data)
        self.assertIsNone(out['autonomous_thresholds_met'])
        self.assertIsNone(out['first_attempts']['timely_linked_right'])
        data[0]['clock'] = 'replay'
        data[3].clear()
        out = run(data)
        self.assertIsNone(out['autonomous_thresholds_met'])
        self.assertIsNone(out['autonomous_transitions']['first_timely_linked_right'])
        self.assertIsNone(out['end_checks'])
        self.assertEqual(out['first_attempts']['linked_right'], 6)

    def test_invalid_start_records(self):
        for change in (dict(version=True), dict(attempt=''), dict(end=0),
                       dict(end=False), dict(begin=-1), dict(extra=1)):
            data = series()
            data[2]['starts'][0].update(change)
            with self.assertRaises(ValueError):
                run(data)
        data = series()
        data[2]['starts'].append(data[2]['starts'][0])
        with self.assertRaises(ValueError):
            run(data)


if __name__ == '__main__':
    unittest.main()
