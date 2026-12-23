import json
from unittest import TestCase

from independent47 import FILE, verify


class EventCheck(TestCase):
    def setUp(self):
        self.data = json.loads(FILE.read_text(encoding="utf-8"))

    def test_times(self):
        out = verify(self.data)
        self.assertEqual(out["close_minus_mirror_s"], 1464)
        self.assertEqual(out["template_before_close_s"], 15)
        self.assertEqual(out["repeat_after_task_closed_s"], 93897)

    def test_replacement_is_not_an_independent_control(self):
        self.data["same_commit_sequence"] = False
        with self.assertRaises(ValueError):
            verify(self.data)

    def test_self_closure_matters(self):
        self.data["requests"][2][3] = False
        with self.assertRaises(ValueError):
            verify(self.data)

    def test_late_explanation_is_not_early_policy(self):
        task = self.data["task"]
        task["preference_updated"] = task["closure_explanation_updated"]
        with self.assertRaises(ValueError):
            verify(self.data)

    def test_different_revision_in_mirror(self):
        self.data["mirror"][1][4] = 0
        with self.assertRaises(ValueError):
            verify(self.data)
