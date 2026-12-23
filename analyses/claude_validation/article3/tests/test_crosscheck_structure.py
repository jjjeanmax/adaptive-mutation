"""Tests for crosscheck/structure.py and crosscheck/code_lines.py: helpers, then the primary records if present."""
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
ARTICLE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ARTICLE / 'crosscheck'))
import code_lines  # noqa: E402
import structure  # noqa: E402


def allocation(policy, kind='items', history='es', keep='e', after='same', gap=False, proactive=True,
               grant='other', distorted=None):
    """One row of truth.jsonl with the fields that predict_from_truth reads."""
    return dict(policy=policy, grant=grant, distorted=distorted,
                job=dict(kind=kind, history=history, keep=keep, after=after, gap=gap, proactive=proactive,
                         target='cell'))


class Helpers(unittest.TestCase):
    def test_middle(self):
        self.assertEqual(structure.middle([3, 1, 2]), [2, 2])
        self.assertEqual(structure.middle([4, 1, 3, 2]), [2, 3])

    def test_prediction_from_the_allocation_alone(self):
        f = structure.predict_from_truth
        # mismatch, mechanism q1: the advertised coordinate 's' is changed; the client keeps 'e' -> not touched
        self.assertEqual(f(allocation('phase')), ('aS', True, 0))
        # the same, but the client keeps 's' -> touched, the task is not completed
        self.assertEqual(f(allocation('phase', keep='s')), ('aS', False, 0))
        # after 'flip' the client takes the other coordinate from memory
        self.assertEqual(f(allocation('phase', after='flip')), ('aS', False, 0))
        # the client refreshes both coordinates: no change can touch it
        self.assertEqual(f(allocation('phase', keep='s', after='both')), ('aS', True, 0))
        # mechanism q5 (retain): the used coordinate; q4 (channel): keep the configuration
        self.assertEqual(f(allocation('phase', kind='retain')), ('aE', False, 0))
        self.assertEqual(f(allocation('phase', kind='channel')), ('a0', True, 0))
        self.assertEqual(f(allocation('observable', kind='retain', history='se')), ('aS', True, 0))
        self.assertEqual(f(allocation('observable', kind='channel')), ('a0', True, 0))
        # no mismatch -> nothing is changed, whatever the policy
        for grant, distorted in (('cell', None), (None, None), ('other', 'x')):
            self.assertEqual(f(allocation('phase', grant=grant, distorted=distorted)), ('a0', True, 0))
        self.assertEqual(f(allocation('static')), ('a0', True, 0))
        # rules that follow the refresh record: the kept coordinate itself, nothing when the record is hidden
        self.assertEqual(f(allocation('linked', keep='s')), ('aS', False, 0))
        self.assertEqual(f(allocation('direct', keep='e', gap=True)), ('a0', True, 0))
        # without the proactive refresh every change costs one background error
        self.assertEqual(f(allocation('reactive', keep='e', proactive=False)), ('aE', False, 1))

    def test_canonical_form(self):
        self.assertEqual(structure.canonical(dict(b=1, a=None)), b'{"a":null,"b":1}\n')

    def test_must(self):
        structure.must(True, 'x')
        with self.assertRaises(ValueError):
            structure.must(False, 'x')


@unittest.skipUnless(structure.available(), 'primary records of the closed-loop series are not available')
class PrimaryRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = json.loads(json.dumps(structure.build(), sort_keys=True))

    def test_stored_json_equals_a_fresh_run(self):
        stored = json.loads((ARTICLE / 'crosscheck' / 'structure.json').read_text(encoding='utf-8'))
        self.assertEqual(self.r, stored)

    def test_second_recount_totals(self):
        t = self.r['total']
        self.assertEqual((t['episodes'], t['exchanges'], t['files']), (2080, 28520, 40))
        self.assertEqual((t['touched_not_completed'], t['touched_completed'], t['untouched_not_completed'],
                          t['untouched_completed']), (211, 0, 0, 1869))
        self.assertEqual((t['with_additional_goal'], t['regular']), (144, 67))
        self.assertEqual((t['profile 410 renewed 200 200'], t['profile 410 410 410 410']), (206, 5))
        self.assertEqual(t['over_3_s'], 0)
        by_task = {n: (s['not_completed_by_task']['with_additional_goal'], s['not_completed_by_task']['regular'])
                   for n, s in self.r['second_recount'].items()}
        self.assertEqual(by_task, dict(pilot1=(31, 17), pilot2=(23, 0), reservation=(42, 34), contrast26=(48, 16)))
        self.assertEqual(self.r['second_recount']['pilot1']['not_completed_by_retry'], dict(again=5, wait=43))

    def test_second_recount_equals_the_first(self):
        path = ARTICLE / 'recount.json'
        if not path.is_file():
            self.skipTest('recount.json is not available')
        first = json.loads(path.read_text(encoding='utf-8'))['series']
        for name, s in self.r['second_recount'].items():
            a, t = first[name], s['task_not_completed']
            self.assertEqual((a['episodes'], a['exchanges']), (s['episodes'], s['exchanges']), name)
            self.assertEqual((a['contingency']['hit/not_reached'], a['contingency']['no_hit/reached']),
                             (t['touched_not_completed'], t['untouched_completed']), name)
            self.assertEqual(a['changes_and_background_errors']['applied_changes'], s['applied_changes'], name)
            for policy, row in s['policies'].items():
                self.assertEqual(a['policies'][policy]['extra_not_reached'], row.get('extra_goal_not_completed', 0))
                self.assertEqual(a['policies'][policy]['routine_lost'], row.get('regular_not_completed', 0))
                self.assertEqual(a['policies'][policy]['background_errors'], row.get('background_errors', 0))

    def test_no_replication(self):
        got = {n: (r['full_points'], r['points_with_exactly_one_episode'], r['episodes_per_full_point'])
               for n, r in self.r['replication'].items()}
        self.assertEqual(got, dict(pilot1=(160, 160, {'1': 160}), pilot2=(160, 160, {'1': 160}),
                                   reservation=(800, 800, {'1': 800}), contrast26=(960, 960, {'1': 960})))

    def test_everything_follows_from_the_allocation(self):
        for name, n in (('reservation', 800), ('contrast26', 960), ('total', 1760)):
            self.assertEqual(self.r['truth_only'][name],
                             dict(episodes=n, action_equal=n, outcome_equal=n, background_errors_equal=n,
                                  all_three_equal=n))

    def test_common_points_of_two_series(self):
        same = dict(common_points=160, same_action=160, same_outcome=160, same_task_profile=160,
                    same_background_profile=160)
        self.assertEqual(self.r['common_points']['static'], same)
        self.assertEqual(self.r['common_points']['phase'], same)
        other = self.r['common_points']['different_rules_direct_and_observable']
        self.assertEqual((other['common_points'], other['same_action'], other['same_outcome']), (160, 128, 140))

    def test_half_of_the_changes_touch_the_kept_coordinate(self):
        for policy in ('phase', 'observable'):
            k = self.r['kept_coordinate']['contrast26'][policy]
            self.assertEqual((k['pairs'], k['same_action_in_both_blocks']), (160, 160))
            self.assertEqual((k['pairs_with_a_change_and_a_kept_coordinate'], k['of_them_exactly_one_block_touched']),
                             (32, 32))
            self.assertEqual((k['changes'], k['changes_where_the_client_keeps_a_coordinate'], k['touched_changes']),
                             (80, 64, 32))
            self.assertEqual((k['extra_goal_not_completed'], k['regular_not_completed']), (24, 8))
            self.assertEqual((k['extra_goal_not_completed_per_change'], k['regular_not_completed_per_change']),
                             ('3/10', '1/10'))
        k = self.r['kept_coordinate']['reservation']
        self.assertEqual((k['phase']['changes'], k['phase']['extra_goal_not_completed'],
                          k['phase']['regular_not_completed']), (40, 12, 4))
        self.assertEqual(k['phase']['same_action_in_both_blocks'], 80)
        for policy in ('linked', 'direct', 'reactive'):       # these rules read the kept coordinate
            self.assertEqual((k[policy]['changes'], k[policy]['extra_goal_not_completed'],
                              k[policy]['regular_not_completed'], k[policy]['same_action_in_both_blocks']),
                             (40, 10, 10, 60))

    def test_model_of_rules_that_do_not_read_the_kept_coordinate(self):
        for name, every, narrow in (('contrast26', (100, 30, 10), (80, 24, 8)), ('reservation', (50, 15, 5), (40, 12, 4))):
            scopes = self.r['rules_without_it'][name]['scopes']
            for scope, expected in (('every mismatch', every), ('mismatch, not the channel mechanism', narrow)):
                self.assertEqual(len(scopes[scope]['rules']), 4)
                for rule in scopes[scope]['rules'].values():
                    self.assertEqual((rule['changes'], rule['extra_goal_not_completed'], rule['regular_not_completed']),
                                     expected, (name, scope))
                    self.assertEqual((rule['extra_per_change'], rule['regular_per_change']), ('3/10', '1/10'))

    def test_admission_and_application(self):
        p = self.r['admission']['contrast26']['policies']
        for policy in ('phase', 'observable'):
            self.assertEqual((p[policy]['candidate_changes'], p[policy]['refused_at_admission'],
                              p[policy]['refused_at_application'], p[policy]['applied_changes']), (80, 0, 0, 80))
            self.assertLess(p[policy]['max_age_at_admission_ns'], self.r['admission']['contrast26']['limit_age_ns'])
        self.assertEqual((p['phase']['max_age_at_admission_ns'], p['observable']['max_age_at_admission_ns']),
                         (103271800, 104698700))
        self.assertEqual((p['phase']['max_compute_ns'], p['observable']['max_compute_ns']), (393100, 198800))
        self.assertEqual((p['phase']['estimator_one_mechanism'], p['phase']['tasks']), (320, 320))
        reasons = self.r['admission_reasons']
        self.assertEqual(reasons['total'], dict(admitted_but_not_applied=7, admitted_changes=456, applied_changes=449,
                                                refused_because_budget_spent=0, tasks=2080))
        for name in ('pilot1', 'pilot2', 'reservation', 'contrast26'):
            self.assertEqual(set(reasons[name]['reasons']), {'admitted', 'hold'}, name)

    def test_changes_of_the_two_rules_in_contrast26(self):
        c = self.r['contrast26_changes']
        for policy in ('phase', 'observable'):
            self.assertEqual((c[policy]['changes'], c[policy]['changes_on_tasks_with_additional_goal'],
                              c[policy]['changes_on_regular_tasks']), (80, 64, 16))
            self.assertEqual(c[policy]['changes_by_condition']['wrong/regular'], 16)
        self.assertEqual((c['tasks_compared'], c['same_candidate'], c['same_admitted'], c['same_applied'],
                          c['same_complete']), (320, 320, 320, 320, 320))
        role = c['phase']['role_estimate_by_action']
        self.assertEqual((role['excluded/aE'], role['excluded/aS']), (8, 8))

    def test_plan_produced_five_classes_of_the_service_record(self):
        for name, episodes in (('reservation', 800), ('contrast26', 960)):
            c = self.r['record_classes'][name]
            self.assertEqual((c['classes'], c['episodes']), (5, episodes))
            self.assertEqual(sorted(k.split()[0] for k in c['by_class']), ['q1', 'q2', 'q3', 'q4', 'q5'])
            self.assertEqual(set(c['by_class'].values()), {episodes // 5})

    def test_price_of_a_change_for_the_background(self):
        b = self.r['background']
        self.assertEqual((b['not_proactive/changes'], b['not_proactive/errors'],
                          b['not_proactive/changes_with_exactly_one_error']), (169, 169, 169))
        self.assertEqual((b['proactive/changes'], b['proactive/errors'], b['proactive/directory_reads']), (280, 0, 280))
        self.assertEqual((b['not_proactive/changes_with_refresh_logged'], b['not_proactive/directory_reads'],
                          b['not_proactive/changes_without_refresh_log']), (40, 40, 129))
        self.assertEqual(b['errors_without_a_change'], 0)

    def test_duration_and_deadline(self):
        t = {n: s['timing'] for n, s in self.r['second_recount'].items()}
        self.assertEqual([t[n]['max_ns_from_order'] for n in ('pilot1', 'pilot2', 'reservation', 'contrast26')],
                         [175249100, 117377200, 183091000, 176042700])
        self.assertEqual([round(t[n]['first_request_to_last_reply_ns'] / 1e9, 2)
                          for n in ('pilot1', 'pilot2', 'reservation', 'contrast26')], [10.43, 10.15, 60.84, 69.41])
        self.assertTrue(all(v['over_3_s_from_order'] == 0 and v['over_3_s_from_prepare'] == 0 for v in t.values()))

    def test_clock_of_the_source_node(self):
        jump = self.r['clocks']['change_of_offset_between_series_ns']
        self.assertEqual(jump['source']['reservation -> contrast26'], -6038203685)
        others = [abs(v) for peer in jump.values() for k, v in peer.items()
                  if not (peer is jump['source'] and k == 'reservation -> contrast26')]
        self.assertLess(max(others), 1_000_000)                       # every other change is below 1 ms
        drift = {(n, peer): row['drift_ns'] for n, s in self.r['clocks']['series'].items() for peer, row in s.items()}
        self.assertEqual(drift['contrast26', 'source'], -1017843)
        self.assertLessEqual(max(abs(v) for k, v in drift.items() if k != ('contrast26', 'source')), 67641)


@unittest.skipUnless(code_lines.available(), 'the audited code is not available')
class CitedLines(unittest.TestCase):
    def test_stored_json_equals_a_fresh_run(self):
        fresh = json.loads(json.dumps(code_lines.build(), sort_keys=True))
        stored = json.loads((ARTICLE / 'crosscheck' / 'code_lines.json').read_text(encoding='utf-8'))
        self.assertEqual(fresh, stored)
        self.assertTrue(fresh['all_found'])

    def test_lines_named_in_the_documents(self):
        c = code_lines.build()['citations']
        got = {k: (v['file'], v['lines']) for k, v in c.items()}
        self.assertEqual(got['budget_spent_is_always_zero'], ('closed_loop/estimate.py', [101]))
        self.assertEqual(got['budget_check'], ('closed_loop/admission.py', [36]))
        self.assertEqual(got['fixture_apply_once'], ('closed_loop/fixture.py', [108]))
        self.assertEqual(got['fixture_four_slots'], ('closed_loop/fixture.py', [130]))
        self.assertEqual(got['client_four_slots'], ('closed_loop/reservation/client.py', [31]))
        self.assertEqual(got['pilot1_apply_call'], ('closed_loop/collect.py', [127]))
        self.assertEqual(got['pilot2_apply_call'], ('closed_loop/run_contrast.py', [89]))
        self.assertEqual(got['reservation_apply_call'], ('closed_loop/reservation/run.py', [80]))
        self.assertEqual(got['contrast26_direct_rule_call'], ('closed_loop/contrast26/run.py', [45]))
        self.assertEqual(got['linked_reads_only_q0_and_dependency'], ('closed_loop/reservation/monitor.py', [80]))
        self.assertEqual(got['seed_type_check'], ('closed_loop/choice.py', [77]))
        self.assertEqual(got['service_record_by_kind'], ('closed_loop/fixture.py', [157]))
        self.assertEqual(got['plan_kinds_contrast26'], ('closed_loop/contrast26/layout.py', [8]))
        self.assertEqual(len(got), 24)


if __name__ == '__main__':
    unittest.main()
