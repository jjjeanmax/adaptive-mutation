import json
from collections import Counter
import unittest
from unittest.mock import patch

import assignment as a


def record(label, budget=20, tokens=("X", "Y"), observations=("A", "B"), context=("E", "M")):
    return a.Run(budget, context, label, len(tokens), tokens, observations)


class AssignmentTests(unittest.TestCase):
    def test_equal_nonblank_only_until_first_gap(self):
        same = [["X", 0], ["A", 0], ["raw_command", "X"]]
        for gap in (same[:2], same[:2] + [["raw_command", "X "]],
                    [[" ", 0], ["A", 0], ["raw_command", " "]]):
            counts = Counter()
            self.assertEqual(a.parse_steps([same, gap, same], counts), (("X",), ("A",)))
            self.assertEqual(counts["agree"], 2)

    def test_visibility(self):
        x = record(0)
        y = record(5, 30, observations=("A", "Z"), context=("C", "M"))
        for view in a.VIEWS:
            for n in range(3):
                self.assertEqual(x.observation(n, view), y.observation(n, view))
                self.assertNotEqual(x.observation(n, view, True), y.observation(n, view, True))
        z = record(0, observations=("Z", "B"))
        self.assertEqual(x.observation(1, a.VIEWS[-1]), z.observation(1, a.VIEWS[-1]))
        self.assertNotEqual(x.observation(2, a.VIEWS[-1]), z.observation(2, a.VIEWS[-1]))
        self.assertEqual(x.observation(0, "current"), ((), (), ()))

    def test_current_ignores_history_and_keeps_raw_spacing(self):
        x, y = record(0), record(0, tokens=("X ", "Y"))
        self.assertEqual(x.observation(2, "current"), y.observation(2, "current"))
        self.assertNotEqual(x.observation(2, "history"), y.observation(2, "history"))

    def test_upper_bound_not_classification(self):
        rows = [record(1), record(0), record(1), record(5, tokens=("Z", "T"))]
        groups = a.group(rows, lambda r: r.observation(1, "current"))
        self.assertEqual(a.ceiling(groups), {
            "max_correct": 3,
            "groups_by_task_count": [1, 1, 0, 0, 0, 0],
            "runs_by_task_count": [1, 3, 0, 0, 0, 0],
            "singleton_groups": 1,
        })

    def test_unique_and_plurality(self):
        for mode in ("unique", "plurality"):
            self.assertIsNone(a.predict(None, mode))
            self.assertIsNone(a.predict({0: 2, 1: 2}, mode))
            self.assertEqual(a.predict({0: 2}, mode), 0)
        self.assertIsNone(a.predict({0: 2, 1: 1}, "unique"))
        self.assertEqual(a.predict({0: 2, 1: 1}, "plurality"), 0)

    def test_target_labels_are_only_for_scoring(self):
        rows = [record(0), record(0), record(1), record(1, 30), record(1, 30),
                record(1, 30, tokens=("U", "V"))]
        result = a.transfer(rows, lambda r: r.observation(1, "history"))
        self.assertEqual(result, {"unique": [0, 0, 3], "plurality": [0, 2, 1], "unseen": 1})

    def test_repeated_full_calls_only_when_complete(self):
        source = record(1)
        target = record(1, 30, observations=("A", "Z"))
        partial = a.Run(30, target.context, 1, 3, target.calls, target.replies)
        rows = [source, target, partial]
        stats, remove = a.repeat_audit(rows)
        self.assertEqual(remove, {id(target)})
        self.assertEqual(stats["calls_and_replies"]["shared_target_runs"], 0)
        self.assertEqual(a.transfer(rows, lambda r: r.calls, remove)["unique"], [1, 0, 0])

    def test_unverified_file_refused(self):
        with patch.object(a.Path, "read_bytes", return_value=b"[]"):
            with self.assertRaises(ValueError):
                a.verified(a.Path("."), "inputs.json")

    def test_offline(self):
        data = json.loads(a.TABLE.read_bytes())
        a.audit(data)
        data["steps"]["3"]["history"]["transfer"]["unique"][1] += 1
        with self.assertRaises(ValueError):
            a.audit(data)


if __name__ == "__main__":
    unittest.main()
