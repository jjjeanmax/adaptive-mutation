from pathlib import Path
import json
import unittest

from score225 import load, minimum_separated, score


class ReceiverTest(unittest.TestCase):
    def test_exact_record(self):
        actual = score(load())
        expected = json.loads(Path(__file__).with_name("score225.json").read_bytes())
        self.assertEqual(json.loads(json.dumps(actual)), expected)
        self.assertEqual(actual["same_observed_and_output"], 2000)
        self.assertEqual(actual["forced_phase_ceiling"], 3000)
        self.assertEqual(actual["changes"]["same_group_new_phase"], 800)

    def test_file_order_is_irrelevant(self):
        data = load()
        data["rows"].reverse()
        self.assertEqual(score(data), score(load()))

    def test_wrong_binding(self):
        data = load()
        data["rows"][0][-1][2] = data["rows"][1][2]
        with self.assertRaisesRegex(ValueError, "different request"):
            score(data)

    def test_missing(self):
        data = load()
        data["rows"].pop()
        with self.assertRaisesRegex(ValueError, "missing task"):
            score(data)

    def test_changed_members(self):
        data = load()
        data["rows"][0][-1][-1][0] += 1
        with self.assertRaisesRegex(ValueError, "different result"):
            score(data)

    def test_late_answer_remains_in_denominator(self):
        data = load()
        r = next(row for row in data["rows"] if row[6] == 0)[-1]
        r[8] = r[11]
        result = score(data)["phases"][0]
        self.assertEqual((result["n"], result["singleton"], result["timely_singleton"]),
                         (3000, 1000, 999))

    def test_pair_lower_bound(self):
        self.assertEqual(minimum_separated(3000, 1000, 1000, 1000), 1450)
        self.assertEqual(minimum_separated(3, 1, 1, 1), 2)
        with self.assertRaises(ValueError):
            minimum_separated(2, 1, 1, 1)
