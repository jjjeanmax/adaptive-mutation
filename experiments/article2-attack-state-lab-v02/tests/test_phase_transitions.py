import json
import unittest

from phase_replay.transitions import summarize


def run(changes, calls):
    truth = [dict(time_s=t, state=q) for t, q in [(0, 0), *changes]]
    return truth, [(i+1)/5 for i in range(len(calls))], calls


class TransitionTests(unittest.TestCase):
    def test_strict_boundaries_and_last_observable_window(self):
        x = summarize([run([(.2, 1), (.3, 1), (.6, 2), (.8, 3)], [0, 1, 1, 2])])
        self.assertEqual((x['transitions'], x['eligible_pairs'], x['correct_pairs']), (2, 2, 2))
        self.assertEqual((x['hits'], x['hits_before_horizon'], x['hits_with_next']), (2, 1, 1))
        self.assertEqual(x['lag_histogram'], {'0': 2})
        self.assertEqual(x['delay_median_ms'], 200.)
        self.assertEqual(json.loads(json.dumps(x, allow_nan=False)), x)

    def test_unknown_counts_as_miss_and_recovery_is_not_persistence(self):
        x = summarize([run([(.15, 3), (.85, 5)], [6, 3, 6, 3, 6, 6])])
        self.assertEqual((x['unknown_calls'], x['no_previous'], x['missed']), (4, 1, 1))
        self.assertEqual((x['hits_250ms'], x['held_250ms'], x['lost_after_hit']), (1, 0, 1))
        self.assertEqual((x['misses_before_hit'], x['misses_after_hit']), (3, 1))
        self.assertEqual((x['stable_pairs'], x['stable_changes']), (4, 3))
        self.assertEqual(x['delay_p95_ms'], 250.)
        self.assertEqual(x['cumulative_hits_ms']['250'], 1)

    def test_no_credit_for_prior_guess_or_cross_run_pair(self):
        x = summarize([run([(.21, 4)], [4, 4]), run([(.1, 2)], [2])])
        self.assertEqual((x['transition_correct'], x['already_predicted']), (2, 1))
        self.assertEqual((x['eligible_pairs'], x['correct_pairs'], x['stable_pairs']), (1, 0, 0))

    def test_short_phase_and_exact_next_onset(self):
        x = summarize([run([(.22, 2), (.26, 3), (.4, 1)], [0, 3, 1])])
        self.assertEqual((x['with_next'], x['without_opportunity'], x['hits_with_next']), (2, 2, 0))
        self.assertEqual((x['hits'], x['missed'], x['correct_pairs']), (1, 2, 1))

    def test_no_transition_and_invalid_inputs(self):
        x = summarize([run([], [0, 6])])
        self.assertIsNone(x['delay_median_ms'])
        self.assertEqual((x['transitions'], x['missed'], x['stable_changes']), (0, 0, 1))
        for item in (run([], [True]), run([], [-1]), run([], [7]), run([(.1, 6)], [0]),
                     ([], [.2], [0]), ([dict(time_s=0, state=0)], [.2, .2], [0, 1])):
            with self.assertRaises(ValueError):
                summarize([item])
