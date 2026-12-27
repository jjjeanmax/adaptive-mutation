"""Only synthetic local rows. No external incident data or observation code."""
from copy import deepcopy
import json
import unittest

import judge239 as j


def sample(count=1, u=0):
    plan = dict(clock='original', uncertainty_ns=u, pairs=[])
    predictions = []
    reference = dict(intervals=[], operations=[])
    applications = []
    for q in range(6):
        begin = q * 1_000_000_000
        reference['intervals'].append(dict(
            session='session.opaque', task='task.opaque', version=1, begin=begin,
            end=begin + 1_000_000_000, phase=q,
            case='case.opaque' if q else None, autonomous=q > 1))
        for i in range(count):
            at = begin + 100 + i * 1000
            key = dict(session='session.opaque', token=f'token.opaque.{q}.{i}')
            op = dict(**key, task='task.opaque', version=1, attempt='attempt.opaque',
                      at=at, method='GET', service=1)
            reference['operations'].append(dict(**op, end=at+500_000_000, object='object.opaque'))
            predictions.append(dict(**op, main=1 << q, fixed=63, binding='source'))
            applications.append(dict(**key, main=1 << q, received=at + 20, used=at + 40))
    plan['pairs'].append(dict(case='case.opaque', service=1, method='GET', object='object.opaque',
                              regular=['session.opaque', 'token.opaque.0.0'],
                              incident=['session.opaque', 'token.opaque.1.0']))
    return plan, predictions, reference, applications


class TestJudge239(unittest.TestCase):
    def test_six_synthetic_phases_no_raw_rows_no_mutation(self):
        data = sample()
        copy = deepcopy(data)
        out = j.audit(*data)
        self.assertEqual(copy, data)
        self.assertNotIn('.opaque', json.dumps(out))
        self.assertEqual(out['total']['timely_linked_right'], 6)
        self.assertEqual(out['autonomous_incidents']['n'], 4)
        self.assertEqual(out['case_results'][0]['n'], 5)
        self.assertEqual(out['pairs']['both_timely_linked_right'], 1)
        self.assertEqual(out['transitions']['both_timely_linked_right'], 5)
        self.assertTrue(out['numeric_thresholds_met'])
        self.assertFalse(out['provenance_verified'])
        self.assertIsNone(out['corporate_validation'])
        self.assertIsNone(out['readiness'])
        for rows in (data[1], data[2]['intervals'], data[2]['operations'], data[3]):
            rows.reverse()
        self.assertEqual(out, j.audit(*data))

    def test_replay_never_reports_liveness(self):
        plan, pred, ref, apps = sample()
        plan['clock'] = 'replay'
        for op in ref['operations']:
            op['end'] = None
        with self.assertRaises(ValueError):
            j.audit(plan, pred, ref, apps)
        out = j.audit(plan, pred, ref, [])
        self.assertEqual(out['total']['right'], 6)
        self.assertEqual(out['pairs']['both_right'], 1)
        self.assertIsNone(out['phases']['q0']['timely_right'])
        self.assertIsNone(out['total']['missing_application'])
        self.assertIsNone(out['total']['missing_operation_end'])
        self.assertIsNone(out['total']['operation_deadline_unproven'])
        self.assertIsNone(out['linked_delay_ns'])
        self.assertIsNone(out['pairs']['both_timely_right'])
        self.assertIsNone(out['transitions']['first_timely_right'])
        self.assertIsNone(out['numeric_thresholds_met'])
        self.assertIsNone(out['mask_thresholds_met'])

    def test_link_errors_and_unbound_masks(self):
        plan, pred, ref, apps = sample()
        pred[1]['task'] = 'other'
        for i, status in enumerate(('absent', 'late', 'ended', 'conflict'), start=2):
            pred[i].update(task=None, version=None, attempt=None, binding=status)
        out = j.audit(plan, pred, ref, apps)
        self.assertTrue(out['mask_thresholds_met'])
        self.assertFalse(out['numeric_thresholds_met'])
        self.assertEqual(out['total']['linked_right'], 1)
        self.assertEqual(out['total']['binding_mismatch'], 1)
        self.assertEqual(out['pairs']['both_linked_right'], 0)
        self.assertEqual(out['case_results'][0]['conflict'], 1)

    def test_wrong_attempt_same_task_and_version(self):
        plan, pred, ref, apps = sample()
        # A retry starts on the same service. The observer retains the original attempt.
        ref['operations'][1]['attempt'] = 'retry.opaque'
        out = j.audit(plan, pred, ref, apps)
        q = out['phases']['q1']
        self.assertEqual((q['n'], q['right'], q['binding_mismatch']), (1, 1, 1))
        self.assertEqual((q['linked_right'], q['timely_linked_right']), (0, 0))
        self.assertEqual(out['pairs']['both_right'], 1)
        self.assertEqual(out['pairs']['both_linked_right'], 0)
        self.assertEqual(out['edges']['q0->q1']['first_timely_linked_right'], 0)
        self.assertEqual(out['edges']['q1->q2']['both_timely_linked_right'], 0)
        self.assertTrue(out['mask_thresholds_met'])
        self.assertFalse(out['numeric_thresholds_met'])
        pred[1]['attempt'] = 'retry.opaque'
        self.assertTrue(j.audit(plan, pred, ref, apps)['numeric_thresholds_met'])

    def test_mismatch_and_absence_never_success(self):
        plan, pred, ref, apps = sample()
        pred[0]['service'] += 1
        pred[1]['method'] = 'POST'
        pred[2]['at'] += 1
        pred.pop()
        apps.pop()
        apps[3]['main'] = 1
        apps.pop()
        out = j.audit(plan, pred, ref, apps)
        total = out['total']
        self.assertEqual((total['n'], total['request_mismatch'], total['right']), (6, 3, 2))
        self.assertEqual(total['missing'], 1)
        self.assertEqual(total['missing_application'], 2)
        self.assertEqual(total['application_mismatch'], 1)
        self.assertEqual(total['timely_right'], 0)
        self.assertEqual(out['pairs']['both_right'], 0)
        self.assertFalse(out['numeric_thresholds_met'])

    def test_integer_thresholds_and_set_exclusions(self):
        plan, pred, ref, apps = sample(20)
        for i in range(4):
            pred[i]['main'] = apps[i]['main'] = 6 if i == 0 else 63
        out = j.audit(plan, pred, ref, apps)
        q0 = out['phases']['q0']
        self.assertEqual((q0['n'], q0['timely_right'], q0['excluded']), (20, 16, 1))
        self.assertEqual((q0['wrong_singleton'], q0['ambiguous']), (0, 4))
        self.assertTrue(out['numeric_thresholds_met'])
        pred[1]['main'] = 2
        self.assertFalse(j.audit(plan, pred, ref, apps)['mask_thresholds_met'])
        pred[1]['main'] = 63
        pred.pop(4)
        self.assertFalse(j.audit(plan, pred, ref, apps)['numeric_thresholds_met'])

    def test_boundaries_and_use_deadlines_with_uncertainty(self):
        plan, pred, ref, apps = sample(u=2)
        ref['intervals'][1]['begin'] += 96
        apps[2]['received'] = pred[2]['at'] + 4
        apps[3]['used'] = apps[3]['received'] + 4
        apps[4]['used'] = pred[4]['at'] + 250_000_000 - 4
        ref['intervals'][5]['end'] = apps[5]['used'] + 4
        out = j.audit(plan, pred, ref, apps)
        total = out['total']
        self.assertEqual((total['n'], total['boundary'], total['timely_right']), (6, 1, 1))
        self.assertEqual((total['order_unproven'], total['deadline_unproven']), (2, 2))
        self.assertEqual(out['linked_delay_ns'], dict(n=3, minimum=40, maximum=249999996,
                                                      total=250000076))
        self.assertEqual(out['phases']['q1']['n'], 1)
        self.assertEqual(out['pairs']['unresolved'], 1)
        self.assertFalse(out['numeric_thresholds_met'])

    def test_unknown_reference_does_not_vanish(self):
        plan, pred, ref, apps = sample()
        ref['operations'][4]['version'] += 1
        pred[5]['token'] = 'extra'
        apps[5]['token'] = 'extra'
        out = j.audit(plan, pred, ref, apps)
        self.assertEqual((out['total']['n'], out['total']['no_interval']), (6, 1))
        self.assertEqual(out['extra_forecasts'], 1)
        self.assertEqual(out['extra_applications'], 1)
        self.assertEqual(out['intervals']['no_requests'], 1)
        self.assertEqual(out['phases']['q4']['n'], 0)
        self.assertIsNone(out['numeric_thresholds_met'])

    def test_strict_operation_end_limits_application_pairs_and_edges(self):
        for gap, expected in ((None, 0), (0, 0), (4, 0), (5, 1)):
            with self.subTest(gap=gap):
                plan, pred, ref, apps = sample(u=2)
                ref['operations'][1]['end'] = None if gap is None else apps[1]['used'] + gap
                out = j.audit(plan, pred, ref, apps)
                total = out['total']
                self.assertEqual(total['missing_operation_end'], int(gap is None))
                self.assertEqual(total['operation_deadline_unproven'], int(gap in (0, 4)))
                self.assertEqual(total['deadline_unproven'], 0)
                self.assertEqual((total['n'], total['linked_right']), (6, 6))
                self.assertEqual(total['timely_right'], 5 + expected)
                self.assertEqual(out['intervals']['any_timely_linked_right'], 5 + expected)
                self.assertEqual(out['pairs']['both_right'], 1)
                self.assertEqual(out['pairs']['both_timely_right'], expected)
                self.assertEqual(out['pairs']['both_timely_linked_right'], expected)
                self.assertEqual(out['edges']['q0->q1']['first_timely_linked_right'], expected)
                self.assertEqual(out['edges']['q1->q2']['both_timely_linked_right'], expected)
                self.assertIs(out['numeric_thresholds_met'], bool(expected))
                self.assertIs(out['mask_thresholds_met'], bool(expected))

    def test_missing_planned_position_prevents_pass_even_if_no_log_mentions_it(self):
        plan, pred, ref, apps = sample(count=2)
        for rows in (pred, ref['operations'], apps):
            rows.pop(0)
        out = j.audit(plan, pred, ref, apps)
        self.assertTrue(all(c['numeric_thresholds_met'] for c in out['phases'].values()))
        self.assertEqual(out['pairs']['missing_reference'], 1)
        self.assertIsNone(out['numeric_thresholds_met'])
        self.assertIsNone(out['mask_thresholds_met'])

    def test_strict_validity_for_linked_hits_and_transitions(self):
        data = sample(u=2)
        apps = data[3]
        limits = {(a['session'], a['token']): a['used'] + 5 for a in apps}
        key = apps[1]['session'], apps[1]['token']
        self.assertTrue(j.audit(*data, valid_until=limits)['numeric_thresholds_met'])
        for limit in (apps[1]['used'] + 4, None):
            if limit is None:
                del limits[key]
            else:
                limits[key] = limit
            out = j.audit(*data, valid_until=limits)
            self.assertTrue(out['binding_deadlines_checked'])
            self.assertEqual(out['total']['binding_deadline_unproven'], 1)
            self.assertFalse(out['numeric_thresholds_met'])
            self.assertTrue(out['mask_thresholds_met'])
            self.assertEqual(out['pairs']['both_timely_linked_right'], 0)
            self.assertEqual(out['edges']['q0->q1']['first_timely_linked_right'], 0)
            self.assertEqual(out['edges']['q1->q2']['both_timely_linked_right'], 0)
            self.assertEqual(out['intervals']['any_timely_linked_right'], 5)
        for invalid in ({key: True}, {key: -1}, {'session': 1}, []):
            with self.assertRaises(ValueError):
                j.audit(*data, valid_until=invalid)

    def test_pairs_fixed_in_plan_unmatched_remain_in_denominator(self):
        plan, pred, ref, apps = sample()
        pair = plan['pairs'][0]
        for field, value, reason in [('object', 'different', 'signature_mismatch'),
                                     ('case', 'other', 'role_mismatch'),
                                     ('incident', ['s', 't'], 'missing_reference')]:
            with self.subTest(field=field):
                p = dict(plan, pairs=[dict(pair, **{field: value})])
                out = j.audit(p, pred, ref, apps)['pairs']
                self.assertEqual((out['n'], out['both_right'], out[reason]), (1, 0, 1))

    def test_transition_first_request_incl_missing_and_long_onset(self):
        plan, pred, ref, apps = sample(count=2)
        pred.pop(2)
        for i in (0, 1):
            k = 4 + i
            ref['operations'][k]['at'] += 250_000_000
            pred[k-1]['at'] += 250_000_000
            apps[k]['received'] += 250_000_000
            apps[k]['used'] += 250_000_000
        out = j.audit(plan, pred, ref, apps)
        self.assertEqual(out['transitions']['first_right'], 4)
        self.assertEqual(out['transitions']['first_timely_right'], 3)
        self.assertEqual(out['phases']['q2']['timely_linked_right'], 2)
        self.assertEqual(out['edges']['q0->q1']['first_right'], 0)
        self.assertEqual(out['edges']['q1->q2']['first_timely_right'], 0)

    def test_transitions_ties_empty_intervals_and_parallel_tasks(self):
        plan, pred, ref, apps = sample(count=2, u=2)
        spans = ref['intervals']
        # A second simultaneous task with the same session has no operations at all.
        spans.extend([dict(s, task='parallel', case='else' if s['phase'] else None)
                      for s in spans[:3]])
        ref['operations'][3]['at'] = pred[3]['at'] = pred[2]['at'] + 4
        pred[3]['main'] = 63
        out = j.audit(plan, pred, ref, apps)
        t = out['transitions']
        self.assertEqual((t['n'], t['no_requests'], t['no_previous_requests']), (7, 2, 2))
        self.assertEqual((t['competing_first'], t['first_right']), (1, 4))
        self.assertEqual(out['intervals']['no_requests'], 3)
        self.assertEqual(sorted(c['n'] for c in out['case_results']), [0, 10])

    def test_gap_version_and_redundant_interval_cuts(self):
        plan, pred, ref, apps = sample()
        spans = ref['intervals']
        spans.append(dict(spans[0], begin=101))
        spans[0]['end'] = 101
        spans[1]['begin'] += 1
        spans[4]['version'] += 1
        out = j.audit(plan, pred, ref, apps)
        self.assertEqual(out['intervals']['n'], 6)
        self.assertEqual(out['intervals']['gaps'], 1)
        self.assertEqual(out['intervals']['version_changes'], 2)
        self.assertEqual(out['transitions']['n'], 2)

    def test_invalid_inputs(self):
        for change in (
                lambda p, a, r, u: p.update(uncertainty_ns=False),
                lambda p, a, r, u: p['pairs'].extend(p['pairs']),
                lambda p, a, r, u: a.append(a[0]),
                lambda p, a, r, u: a[0].update(main=True),
                lambda p, a, r, u: a[0].update(fixed=64),
                lambda p, a, r, u: a[0].update(binding='absent'),
                lambda p, a, r, u: a[0].update(binding='absent', task=None, version=None),
                lambda p, a, r, u: a[0].update(attempt=None),
                lambda p, a, r, u: a[0].pop('attempt'),
                lambda p, a, r, u: r['operations'][0].pop('attempt'),
                lambda p, a, r, u: r['operations'][0].update(attempt=None),
                lambda p, a, r, u: r['operations'][0].update(attempt='bad/id'),
                lambda p, a, r, u: a[0].update(phase=0),
                lambda p, a, r, u: r['intervals'][0].update(phase=6),
                lambda p, a, r, u: r['intervals'][0].update(case='wrong'),
                lambda p, a, r, u: r['intervals'][0].update(autonomous=1),
                lambda p, a, r, u: r['intervals'][0].update(version=0),
                lambda p, a, r, u: r['intervals'][1].update(begin=1),
                lambda p, a, r, u: r['operations'][0].update(object=''),
                lambda p, a, r, u: r['operations'][0].update(session='bad/id'),
                lambda p, a, r, u: r['operations'][0].update(at=[]),
                lambda p, a, r, u: r['operations'][0].pop('end'),
                lambda p, a, r, u: r['operations'][0].update(end=True),
                lambda p, a, r, u: r['operations'][0].update(end=100),
                lambda p, a, r, u: r['operations'][0].update(end=0),
                lambda p, a, r, u: u.append(u[0]),
                lambda p, a, r, u: u[0].update(received=-1),
        ):
            data = sample()
            change(*data)
            with self.assertRaises(ValueError):
                j.audit(*data)


if __name__ == '__main__':
    unittest.main()
