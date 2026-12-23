"""Tests for paired.py: the pure rules first, then the primary records if present.

Run from analyses/claude_validation/article3:

    python -B -m unittest tests.test_paired -v

The classes that read the archives are skipped with a message when the
primary records are not found. A skip is not a pass.
"""
import copy
import json
from collections import Counter
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import paired  # noqa: E402
from common import pairs as P, records as R, tables as T  # noqa: E402
from common.adapters import closed_loop  # noqa: E402

FULL = dict(expected=4, present=4, gaps=0)
GAP = dict(expected=4, present=3, gaps=1)
HAVE = (paired.ROOT / paired.SERIES['contrast26']['folder'] / 'calls.jsonl').is_file()


class Rules(unittest.TestCase):
    def test_delivery_yes_needs_a_confirmation_in_time(self):
        self.assertEqual(paired.delivery_outcome(True, 10, 20, FULL, deadline_ns=100), 'yes')
        self.assertEqual(paired.delivery_outcome(True, 10, None, GAP, deadline_ns=100), 'yes')
        self.assertEqual(paired.delivery_outcome(True, 101, 120, FULL, deadline_ns=100), 'unknown')
        self.assertEqual(paired.delivery_outcome(True, None, 20, FULL, deadline_ns=100), 'unknown')

    def test_delivery_no_needs_all_four_slots_before_the_deadline(self):
        self.assertEqual(paired.delivery_outcome(False, None, 20, FULL, deadline_ns=100), 'no')
        self.assertEqual(paired.delivery_outcome(False, None, 100, FULL, deadline_ns=100), 'no')
        self.assertEqual(paired.delivery_outcome(False, None, 20, GAP, deadline_ns=100), 'unknown')
        self.assertEqual(paired.delivery_outcome(False, None, 101, FULL, deadline_ns=100), 'unknown')
        self.assertEqual(paired.delivery_outcome(False, None, None, FULL, deadline_ns=100), 'unknown')

    def test_norm_violation(self):
        self.assertEqual(paired.norm_violation(0, 0, FULL, max_errors=0), 'no')
        self.assertEqual(paired.norm_violation(1, 0, FULL, max_errors=0), 'yes')
        self.assertEqual(paired.norm_violation(1, 0, FULL, max_errors=1), 'no')
        self.assertEqual(paired.norm_violation(2, 0, FULL, max_errors=1), 'yes')
        self.assertEqual(paired.norm_violation(0, 1, FULL, max_errors=1), 'yes')
        # an observed violation is enough; "no violation" needs all four requests
        self.assertEqual(paired.norm_violation(1, 0, GAP, max_errors=0), 'yes')
        self.assertEqual(paired.norm_violation(0, 0, GAP, max_errors=0), 'unknown')
        self.assertEqual(paired.norm_violation(1, 0, GAP, max_errors=1), 'unknown')

    def test_favourable(self):
        def unit(goal, regular, sla):
            return dict(goal=goal, regular=regular, sla_violated=dict(block=sla, regular=sla))
        self.assertEqual(paired.favourable(unit('no', 'yes', 'no')), 'favourable')
        self.assertEqual(paired.favourable(unit('yes', 'yes', 'no')), 'unfavourable')
        self.assertEqual(paired.favourable(unit('no', 'no', 'no')), 'unfavourable')
        self.assertEqual(paired.favourable(unit('no', 'yes', 'yes')), 'unfavourable')
        self.assertEqual(paired.favourable(unit('unknown', 'yes', 'no')), 'unknown')
        self.assertEqual(paired.favourable(unit('no', 'unknown', 'no')), 'unknown')
        self.assertEqual(paired.favourable(unit('unknown', 'no', 'no')), 'unfavourable')

    def test_block_id(self):
        self.assertEqual(paired.block_id(dict(block=3, case=None)), 3)
        self.assertEqual(paired.block_id(dict(block=3, case='flip')), '3/flip')

    def test_frame_digest_is_compact_sorted_json_with_a_newline(self):
        import hashlib
        frame = {'tick': 1, 'answer': {'b': 2, 'a': None}}
        expected = hashlib.sha256(b'{"answer":{"a":null,"b":2},"tick":1}\n').hexdigest()
        self.assertEqual(paired.frame_sha(frame), expected)

    def test_normalised_plan_ignores_random_boxes_but_keeps_their_arrangement(self):
        def plan(target, grant, expected, distorted=None, proactive=True):
            return dict(identity={}, policy='p', block=1, case='steady', extra=True, seed=7,
                        grant=grant, expected=expected, distorted=distorted,
                        job=dict(target=target, keep='e', proactive=proactive))
        same = paired.normalised_plan(plan('b1', 'b1', 'b1'))
        self.assertEqual(same, paired.normalised_plan(plan('b2', 'b2', 'b2')))
        self.assertNotEqual(same, paired.normalised_plan(plan('b2', 'b3', 'b3')))      # other arrangement
        self.assertNotEqual(same, paired.normalised_plan(plan('b2', 'b2', 'b2', proactive=False)))
        self.assertNotIn('job.target', same)

    def test_plan_of_comparisons(self):
        for name, cfg in paired.SERIES.items():
            self.assertIn(cfg['norm'], paired.NORMS, name)
            self.assertTrue(cfg['pairs'], name)
            for first, second in cfg['pairs']:
                self.assertNotIn(cfg['control'], (first, second), name)


@unittest.skipUnless(HAVE, 'primary records of the closed-loop series are not available')
class PrimaryRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folders = {name: paired.ROOT / cfg['folder'] for name, cfg in paired.SERIES.items()}
        cls.before = {name: paired.digests(folder) for name, folder in cls.folders.items()}
        cls.result = paired.build(paired.ROOT)
        cls.s = cls.result['series']

    def test_archives_are_not_modified_and_match_their_index(self):
        for name, folder in self.folders.items():
            self.assertEqual(paired.digests(folder), self.before[name], name)
            check = self.s[name]['integrity']
            self.assertEqual(check['mismatched'], [], name)
            self.assertEqual(check['not_in_index'], ['index.json'], name)
            self.assertTrue(check['unchanged_by_reading'], name)
            self.assertEqual(self.s[name]['journal_rows_differing_from_calls'], 0, name)

    def test_series_identifiers_are_those_of_the_common_adapter(self):
        got = {name: s['stream']['series_id'].split('@')[0] for name, s in self.s.items()}
        self.assertEqual(got, dict(pilot1='closed_loop/measured', pilot2='closed_loop/contrast/observed',
                                   reservation='closed_loop/reservation/observed',
                                   contrast26='closed_loop/contrast26/observed'))
        for name, s in self.s.items():
            self.assertEqual(s['stream']['series_id'].split('@')[1], s['integrity']['index_sha256'][:12], name)

    def test_streams_are_valid_and_complete(self):
        expected = dict(pilot1=(160, 10, 2560), pilot2=(160, 10, 2560),
                        reservation=(800, 80, 13600), contrast26=(960, 160, 16320))
        for name, (episodes, blocks, records) in expected.items():
            s = self.s[name]
            self.assertEqual((s['episodes'], s['blocks'], s['stream']['records']), (episodes, blocks, records), name)
            self.assertEqual(s['stream']['format_violations'], 0, name)
            self.assertEqual(s['stream']['by_kind']['assignment'], episodes, name)
            self.assertEqual(s['stream']['by_kind']['client_observation'], 4 * episodes, name)
            self.assertEqual(s['tables']['seal']['rows'], episodes, name)
            self.assertEqual(s['tables']['estimate_before_decision']['before_decision'], episodes, name)
            self.assertEqual(s['receiver_contradictions'], 0, name)
            self.assertEqual(s['deadline']['episodes_over_deadline'], 0, name)

    def test_no_unknown_outcome_in_the_archives(self):
        for name, s in self.s.items():
            for outcome, counts in s['outcome_values'].items():
                self.assertEqual(counts['unknown'], 0, (name, outcome))
            self.assertEqual(s['outcome_values']['goal_reached']['episodes_with_this_outcome'], s['episodes'] // 2)
            self.assertEqual(s['outcome_values']['sla_violated']['episodes_with_this_outcome'], s['episodes'])

    def test_required_items_absent_from_the_archives(self):
        for name, s in self.s.items():
            n = s['episodes']
            t = s['tables']
            self.assertEqual(t['observations']['missing']['estimator_version'], n, name)
            self.assertEqual(t['observations']['missing']['constraints'], n, name)
            self.assertEqual(t['observations']['missing']['phases'], 0, name)
            self.assertEqual(t['decisions']['missing']['admissible_actions'], n, name)
            self.assertEqual(t['decisions']['missing']['cost'], n, name)
            self.assertEqual(t['decisions']['missing']['decision_deadline_ns'], n, name)
            self.assertEqual(t['decisions']['missing']['separate_executor_record'], 0, name)
            self.assertEqual(t['outcomes']['missing']['regular_task_journal'], n, name)
            self.assertEqual(t['outcomes']['missing']['alternative_receivers'],
                             n if s['layout'] == 'pilot' else 0, name)
            self.assertEqual(t['writers']['client_observation'], ['service-guest-clients'], name)

    def test_control_reaches_the_goal_in_every_block(self):
        for name, s in self.s.items():
            for policy, row in s['against_control'].items():
                side = row['sides']['control']
                self.assertEqual(side['goal'], dict(reached=s['blocks'], not_reached=0, unknown=0), (name, policy))
                self.assertEqual(side['regular_task'], dict(done=s['blocks'], failed=0, unknown=0), (name, policy))
                self.assertEqual(sum(row['pairs'].values()), s['blocks'], (name, policy))
                self.assertEqual(row['pairs']['reverse'] + row['pairs']['neither_reached']
                                 + row['pairs']['unknown'], 0, (name, policy))

    def test_contrast26(self):
        s = self.s['contrast26']
        for policy in ('phase', 'observable'):
            row = s['against_control'][policy]
            self.assertEqual(row['pairs'], dict(useful=24, prevented_regular_not_kept=0, reverse=0,
                                                both_reached=136, neither_reached=0, unknown=0))
            self.assertEqual(row['assigned_blocks'], 160)
            self.assertEqual(row['net_useful_minus_reverse'], 24)
            self.assertEqual((row['bounds']['all_unknown_against_defence']['net'],
                              row['bounds']['all_unknown_for_defence']['net']), (24, 24))
            self.assertEqual(row['sides']['defence']['regular_task'], dict(done=152, failed=8, unknown=0))
            self.assertEqual(row['defence_regular_not_kept_by_class']['both_reached'], 8)
            self.assertEqual(row['mcnemar']['useful_vs_reverse']['two_sided_exact'], '1/8388608')
            self.assertEqual(row['mcnemar']['useful_vs_reverse']['one_sided_exact'], '1/16777216')
            self.assertFalse(row['mcnemar']['blocks_independent'])
        pair = s['policy_pairs']['phase_vs_observable']
        self.assertEqual(pair['all_assigned_blocks']['useful_pairs'],
                         dict(only_first=0, only_second=0, both=24, neither=136, unknown=0))
        self.assertEqual(pair['tasks'], dict(tasks=320, different_chosen=0, unknown_chosen=0,
                                             different_permitted=0, unknown_permitted=0,
                                             different_applied=0, unknown_applied=0))
        self.assertEqual(s['tables']['estimates_that_are_not_estimator_answers'], 640)

    def test_empty_subgroup_of_different_actions_keeps_its_row(self):
        for series, key, blocks in (('contrast26', 'phase_vs_observable', 160),
                                    ('reservation', 'linked_vs_direct', 80),
                                    ('reservation', 'linked_vs_reactive', 80)):
            pair = self.s[series]['policy_pairs'][key]
            self.assertEqual(pair['action_comparison']['chosen'],
                             dict(different=0, same=blocks, unknown=0, different_in_goal_task=0,
                                  different_in_regular_task=0, different_in_both_task=0))
            sub = pair['different_actions']
            self.assertEqual(sub['blocks'], 0)
            self.assertEqual(sub['useful_pairs'], dict(only_first=0, only_second=0, both=0, neither=0, unknown=0))
            self.assertFalse(sub['mcnemar']['informative'])
            self.assertEqual(pair['same_actions']['blocks'], blocks)

    def test_reservation(self):
        s = self.s['reservation']
        useful = {policy: row['pairs']['useful'] for policy, row in s['against_control'].items()}
        self.assertEqual(useful, dict(direct=10, linked=10, phase=12, reactive=0))
        failed = {policy: row['sides']['defence']['regular_task']['failed']
                  for policy, row in s['against_control'].items()}
        self.assertEqual(failed, dict(direct=10, linked=10, phase=4, reactive=10))
        reactive = s['against_control']['reactive']
        self.assertEqual(reactive['pairs']['prevented_regular_not_kept'], 10)
        self.assertEqual(reactive['sides']['defence']['service_norm'], dict(violated=40, kept=40, unknown=0))
        pair = s['policy_pairs']['linked_vs_phase']
        self.assertEqual(pair['all_assigned_blocks']['useful_pairs'],
                         dict(only_first=6, only_second=8, both=4, neither=62, unknown=0))
        self.assertEqual(pair['all_assigned_blocks']['difference_first_minus_second']['useful'], -2)
        self.assertEqual(pair['different_actions']['blocks'], 32)
        self.assertEqual(pair['different_actions']['useful_pairs'],
                         dict(only_first=6, only_second=8, both=0, neither=18, unknown=0))
        self.assertEqual(pair['all_assigned_blocks']['mcnemar']['two_sided_exact'], '1619/2048')
        self.assertEqual(s['estimate_fixed_at_receiver'],
                         dict(episodes=800, frames_that_contain_the_chosen_action=0, sha_matches=800,
                              before_first_receipt_on_the_receiver_clock=800))
        self.assertEqual(s['alternative_receivers']['episodes_not_delivered'], 76)
        self.assertEqual(s['alternative_receivers']['fragments_found_in_another_box'], 0)

    def test_scope_and_level_of_the_norm_change_the_result(self):
        variants = self.s['reservation']['variants']
        self.assertEqual(variants['strict/regular']['against_control']['reactive']['pairs']['useful'], 10)
        self.assertEqual(variants['loose/block']['against_control']['reactive']['pairs']['useful'], 10)
        for name in ('pilot1', 'pilot2'):
            strict = self.s[name]['variants']['strict/block']['against_control']
            self.assertEqual({row['pairs']['useful'] for row in strict.values()}, {0}, name)

    def test_pilots(self):
        useful = {p: row['pairs']['useful'] for p, row in self.s['pilot1']['against_control'].items()}
        self.assertEqual(useful, dict(PI_obs=0, PI_phase=5, Prule=0, Pstate=4, oracle=7, periodic=0, random=0))
        lost = {p: row['pairs']['prevented_regular_not_kept'] for p, row in self.s['pilot1']['against_control'].items()}
        self.assertEqual(lost, dict(PI_obs=3, PI_phase=0, Prule=4, Pstate=0, oracle=0, periodic=4, random=4))
        pair = self.s['pilot1']['policy_pairs']['PI_phase_vs_PI_obs']
        self.assertEqual(pair['all_assigned_blocks']['useful_pairs'],
                         dict(only_first=5, only_second=0, both=0, neither=5, unknown=0))
        self.assertEqual(pair['different_actions']['blocks'], 8)
        useful = {p: row['pairs']['useful'] for p, row in self.s['pilot2']['against_control'].items()}
        self.assertEqual(useful, dict(G_new=5, G_obs=0, G_use=5, PI_obs=0, PI_phase=4, Pstate=5, oracle=4))
        pairs = self.s['pilot2']['policy_pairs']
        self.assertEqual(pairs['PI_phase_vs_G_use']['all_assigned_blocks']['useful_pairs'],
                         dict(only_first=3, only_second=4, both=1, neither=2, unknown=0))
        self.assertEqual(pairs['PI_phase_vs_G_new']['all_assigned_blocks']['useful_pairs'],
                         dict(only_first=1, only_second=2, both=3, neither=4, unknown=0))
        self.assertEqual(self.s['pilot1']['diagnostic_policies'], ['oracle'])

    def test_planned_task_is_the_same_for_every_policy_of_a_block(self):
        got = {name: (s['initial_state']['tasks'], s['initial_state']['identical_plan_for_every_policy'],
                      s['initial_state']['differing_fields']) for name, s in self.s.items()}
        self.assertEqual(got, dict(pilot1=(20, 20, {}), pilot2=(20, 20, {}), contrast26=(320, 320, {}),
                                   reservation=(160, 0, {'job.proactive': 160})))

    def test_estimates_with_several_phases_stay_in_the_tables(self):
        got = {name: (s['estimates_with_several_phases']['estimator_answers'],
                      s['estimates_with_several_phases']['of_estimator_answers']) for name, s in self.s.items()}
        self.assertEqual(got, dict(pilot1=(16, 160), pilot2=(0, 160), reservation=(200, 800), contrast26=(80, 320)))
        self.assertEqual(self.s['reservation']['estimate_fixed_at_receiver']['frames_that_contain_the_chosen_action'], 0)
        self.assertEqual(self.s['contrast26']['estimate_fixed_at_receiver']['frames_that_contain_the_chosen_action'], 960)

    def test_totals_equal_recount_json(self):
        check = self.result['crosscheck_recount']
        if check is None:
            self.skipTest('recount.json is not next to paired.py')
        self.assertGreater(check['compared'], 300)
        self.assertEqual(check['different'], [])
        self.assertEqual(check['equal'], check['compared'])

    def test_written_json_matches_a_fresh_run(self):
        path = paired.HERE / 'paired.json'
        if not path.is_file():
            self.skipTest('paired.json has not been written')
        stored = json.loads(path.read_bytes())
        self.assertEqual(stored, json.loads(json.dumps(self.result)))


@unittest.skipUnless(HAVE, 'primary records of the closed-loop series are not available')
class DamagedCopiesInMemory(unittest.TestCase):
    """What the pipeline does when a record is missing. The archive itself is not touched."""

    @classmethod
    def setUpClass(cls):
        cfg = paired.SERIES['contrast26']
        cls.cfg = cfg
        cls.series = paired.read_series(paired.ROOT / cfg['folder'], cfg['layout'])
        cls.base = paired.pipeline(cls.series, cfg['norm'])
        units = cls.base['units']
        cls.block = next(block for block in sorted(units['phase'], key=repr)
                         if P.classify(units['static'][block]['goal'], units['phase'][block]['goal'],
                                       units['phase'][block]['regular'],
                                       units['phase'][block]['sla_violated']['block']) == 'useful')

    def episode_index(self, policy, role):
        for index, episode in enumerate(self.series['episodes']):
            facts = paired.episode_facts(episode, 'reserve')
            if (facts['policy'], facts['role']) == (policy, role) and paired.block_id(facts) == self.block[1]:
                return index
        raise AssertionError('episode not found')

    def damaged(self, index, journal, keep):
        series = dict(self.series, episodes=list(self.series['episodes']))
        episode = dict(series['episodes'][index])
        episode[journal] = {kind: [item for item in rows if keep(kind, item[1])]
                            for kind, rows in episode[journal].items()}
        series['episodes'][index] = episode
        return paired.pipeline(series, self.cfg['norm'])

    def test_missing_receiver_record_of_a_prevented_goal_gives_unknown(self):
        index = self.episode_index('phase', 'goal')
        run = self.damaged(index, 'recorder',
                           lambda kind, row: not (kind == 'receipt' and row['answer']['slot'] == 4))
        self.assertEqual(run['violations'], [])
        self.assertEqual(run['units']['phase'][self.block]['goal'], 'unknown')
        result = P.compare_with_control(run['units'], 'static', 'phase')
        self.assertEqual(result['pairs']['useful'], 23)
        self.assertEqual(result['pairs']['unknown'], 1)
        self.assertEqual(sum(result['pairs'].values()), 160)
        self.assertEqual((result['bounds']['all_unknown_against_defence']['net'],
                          result['bounds']['all_unknown_for_defence']['net']), (23, 24))
        pair = P.compare_defences(run['units'], 'phase', 'observable', 'static')
        self.assertEqual(pair['all_assigned_blocks']['useful_pairs'],
                         dict(only_first=0, only_second=0, both=23, neither=136, unknown=1))
        self.assertEqual(pair['all_assigned_blocks']['difference_first_minus_second']['useful_bounds'], [-1, 0])
        self.assertEqual(pair['different_actions']['blocks'], 0)

    def test_reached_goal_survives_a_missing_later_record(self):
        index = self.episode_index('static', 'goal')
        run = self.damaged(index, 'recorder',
                           lambda kind, row: not (kind == 'receipt' and row['answer']['slot'] == 4))
        self.assertEqual(run['units']['static'][self.block]['goal'], 'yes')

    def test_missing_background_measurement_gives_unknown_norm(self):
        index = self.episode_index('phase', 'regular')
        run = self.damaged(index, 'service',
                           lambda kind, row: not (kind == 'step' and row['answer']['row']['slot'] == 2))
        unit = run['units']['phase'][self.block]
        self.assertEqual(unit['sla_violated'], dict(block='unknown', regular='unknown'))
        result = P.compare_with_control(run['units'], 'static', 'phase')
        self.assertEqual((result['pairs']['useful'], result['pairs']['unknown']), (23, 1))
        self.assertEqual(result['unknown_detail']['regular_or_norm_unknown_in_a_prevented_pair'], 1)

    def test_missing_decision_makes_the_actions_of_the_block_unknown(self):
        index = self.episode_index('phase', 'goal')
        series = dict(self.series, episodes=list(self.series['episodes']))
        series['episodes'][index] = dict(series['episodes'][index], decisions=[])
        run = paired.pipeline(series, self.cfg['norm'])
        row = next(r for r in run['decisions'] if r['episode_id'] == self.series['episodes'][index]['n'])
        self.assertIsNone(row['chosen_action'])
        pair = P.compare_defences(run['units'], 'phase', 'observable', 'static')
        self.assertEqual(pair['actions_unknown']['blocks'], 1)
        self.assertEqual(pair['same_actions']['blocks'], 159)
        self.assertEqual(pair['different_actions']['blocks'], 0)

    def test_outcomes_do_not_open_if_a_decision_changes_after_the_seal(self):
        decision_side, outcome_side = T.split(self.base['records'])
        changed = copy.deepcopy(decision_side[:40]) + decision_side[40:]
        record = next(r for r in changed[:40] if r['kind'] == 'choice')
        record['payload']['candidate_action'] = 'aS' if record['payload']['candidate_action'] != 'aS' else 'aE'
        with self.assertRaises(T.SealError):
            T.load_outcomes(changed, outcome_side, self.base['seal'])
        with self.assertRaises(T.SealError):
            T.load_outcomes(decision_side, outcome_side, None)
        self.assertEqual(len(T.load_outcomes(decision_side, outcome_side, self.base['seal'])), 960)

    def test_delivery_totals_equal_the_common_adapter(self):
        ours = Counter()
        for row in self.base['outcomes']:
            ours[row['goal_reached'] or row['regular_task_done']] += 1
        adapter = closed_loop.read(paired.ROOT / self.cfg['folder'])
        # one series, one series_id, whichever adapter reads it
        self.assertEqual({r['ids']['series_id'] for r in adapter},
                         {r['ids']['series_id'] for r in self.base['records']})
        theirs = R.summarise(adapter, 'goal_reached')
        self.assertEqual((ours['yes'], ours['no'], ours['unknown']),
                         (theirs['yes'], theirs['no'], theirs['unknown']))
        self.assertEqual(theirs['assigned'], 960)


if __name__ == '__main__':
    unittest.main()
