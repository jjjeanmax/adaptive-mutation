"""Frozen exact-boundary partition arithmetic; no archival result fabricated."""
import unittest
import archive_transition_diagnostic_r08b as audit


class ArchiveBoundaryTests(unittest.TestCase):
    def run_value(self):
        return {"end_s": 1., "observation_end_s": 1.,
            "events": [{"occurred_s": instant} for instant in (.05, .25, .65, .85)],
            "truth": [{"time_s": 0., "state": 0, "reason": "start"},
                      {"time_s": .2, "state": 1, "reason": "service_observed"},
                      {"time_s": .4, "state": 0, "reason": "configuration_response"},
                      {"time_s": 1., "state": 2, "reason": "observation_horizon"}]}

    def test_frozen_definitions_load(self):
        self.assertIn("[start,end)", audit.load_definitions()["definition"])

    def test_exact_right_edge_belongs_to_following_window_and_initialization_excluded(self):
        value = audit.partition_windows(self.run_value(), count=5)
        self.assertEqual(set(value["primary"]), {1, 2})
        self.assertNotIn(0, value["primary"])
        self.assertEqual(value["counts"]["initial_phase_initializations_excluded"], 1)
        self.assertEqual(value["counts"]["outside_observation_transition_reasons"], {"observation_horizon": 1})

    def test_next_means_exact_next_window_even_when_empty(self):
        run = self.run_value();run["truth"] = run["truth"][:2]
        value = audit.partition_windows(run, count=5)
        self.assertEqual(set(value["plus_one_window"]), {1, 2})
        self.assertNotIn(2, value["nonempty"]);self.assertNotIn(3, value["plus_one_window"])
        self.assertEqual(value["counts"]["next_only_empty"], 1)

    def test_original_strict_end_label_is_retained_and_missing_oracle_is_not_q0(self):
        truth = self.run_value()["truth"]
        self.assertEqual(audit.label_at_end(truth, .2), 0)
        self.assertEqual(audit.label_at_end(truth, .200001), 1)
        self.assertIsNone(audit.label_at_end([], .2))

    def test_abstention_counts_as_miss_and_unknown_is_separate(self):
        stats = audit._empty()
        audit._add(stats, 0, -1, []);audit._add(stats, 1, 1, []);audit._add(stats, None, 0, [])
        result = audit._finish(stats)
        self.assertEqual(result["observed"], 3);self.assertEqual(result["known"], 2);self.assertEqual(result["unknown_oracle"], 1)
        self.assertEqual(result["accuracy_abstentions_as_miss"], .5)
        self.assertEqual(result["confusion_6x7"][0][6], 1)

    def test_configuration_reason_and_overlaps_remain_original(self):
        value = audit.partition_windows(self.run_value(), count=5)
        self.assertEqual(value["primary"][2][0]["reason"], "configuration_response")
        self.assertEqual({item["reason"] for item in value["plus_one_window"][2]}, {"configuration_response", "service_observed"})


if __name__ == "__main__":unittest.main()
