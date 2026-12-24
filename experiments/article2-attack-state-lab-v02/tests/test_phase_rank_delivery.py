"""Passive timing checks without the r06 archive or a running service."""
import json
import unittest

from phase_replay.rank_delivery import HERE, GRID, PROFILES, summarize, validate


def scoring(changes, trace):
    truth = [dict(time_s=t, state=q) for t, q in [(0, 0), *changes]]
    ends = [(i+1)/5 for i in range(len(trace))]
    return summarize([(dict(truth=truth), trace)], ends)


class RankDeliveryTests(unittest.TestCase):
    def test_exact_answer_alignment(self):
        validate([(1, 0), (1, 6)], iter([0, 6]))
        for obs in [[(1, 6), (1, 0)], [(1, 0)], [(True, 0), (1, 6)],
                    [(1, False), (1, 6)], [(0, 0), (1, 6)]]:
            with self.assertRaises(ValueError):
                validate(obs, iter([0, 6]))

    def test_transition_exact_boundary_and_censoring(self):
        x = scoring([(.2, 1), (.5, 2)], [(1, 0), (100_000_000, 1), (1, 2)])
        self.assertEqual(x['other_crossings'], 2)
        self.assertEqual(x['last_censored'], 1)
        self.assertEqual(x['denominators'], [1, 1, 1, 0, 0, 0])
        self.assertEqual(x['timely_same_state'], [0]*6)
        self.assertEqual(x['transitions'], 2)
        self.assertEqual(x['delivered_250ms_before_next'], 0)

    def test_two_different_deadlines(self):
        for ns, hit in [(50_000_000, 1), (50_000_001, 0)]:
            x = scoring([(.2, 1)], [(1, 1), (ns, 1), (1, 1)])
            self.assertEqual(x['timely_same_state'][1], 1)
            self.assertEqual(x['delivered_250ms_by_phase'][1], hit)
        x = scoring([], [(250_000_000, 0), (250_000_001, 0), (1, 6), (1, 6)])
        self.assertEqual(x['timely_same_state'][0], 1)
        self.assertEqual(x['within_250ms'], 3)

    def test_count_every_change_even_in_one_window(self):
        x = scoring([(.05, 2), (.15, 3), (.16, 3)], [(1, 3), (1, 6)])
        self.assertEqual(x['transitions_by_phase'], [0, 0, 1, 1, 0, 0])
        self.assertEqual(x['delivered_250ms_by_phase'], [0, 0, 0, 1, 0, 0])

    def test_thresholds_use_every_cut_and_each_phase_separately(self):
        trace = [(1, 0)]*16 + [(1, 6)]*3 + [(1, 4)]
        x = scoring([], trace)
        self.assertEqual(x['pass_phase'], [0])
        self.assertEqual(x['timely_rate'][0], .8)
        self.assertEqual(x['exclusion_rate'][0], .05)
        self.assertIsNone(x['exclusion_rate'][1])
        for i, call in [(0, 6), (16, 2)]:
            variant = trace.copy()
            variant[i] = (1, call)
            self.assertEqual(scoring([], variant)['pass_phase'], [])

    def test_profile_counts_match_separate_frozen_replay(self):
        stats = json.loads((HERE/'rank_delivery.json').read_bytes())
        comparison = json.loads((HERE/'rank_result.json').read_bytes())
        for profile in PROFILES:
            row = stats[profile]
            replay = comparison[profile]['methods']['ranked']
            self.assertEqual(row['n'], 72*len(GRID))
            self.assertEqual(row['last_censored'], 72)
            self.assertEqual(row['confusion'], replay['all']['confusion'])
            self.assertEqual(sum(row['excluded']), replay['all']['excluded'])
            self.assertEqual(row['transitions'], replay['transitions']['transitions'])
            self.assertLessEqual(row['delivered_250ms_before_next'],
                                 replay['transitions']['hits_250ms'])


if __name__ == '__main__':
    unittest.main()
