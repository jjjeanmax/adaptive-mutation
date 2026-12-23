import json
from unittest import TestCase

from independent45 import SNAPSHOT, verify


class TargetChange(TestCase):
    def setUp(self):
        self.data = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
        self.first, self.second = self.data["merges"]

    def test_intervals(self):
        result = verify(self.data)
        first, second = result["offsets"]
        self.assertEqual(first["last_job_to_change_s"], 98)
        self.assertEqual(first["change_to_merge_s"], 3)
        self.assertEqual(second["last_job_to_merge_s"], 29)
        self.assertEqual(result["restore_after_s"], 3633)

    def test_final_card_cannot_replace_the_original_target(self):
        self.first["original"] = self.first["final"]
        with self.assertRaises(ValueError):
            verify(self.data)

    def test_missing_event(self):
        self.first["change"] = None
        with self.assertRaises(ValueError):
            verify(self.data)

    def test_late_event(self):
        self.first["change"] = self.first["merged"]
        with self.assertRaises(ValueError):
            verify(self.data)

    def test_late_check(self):
        self.second["last_job"] = self.second["merged"]
        with self.assertRaises(ValueError):
            verify(self.data)

    def test_no_verified_restore(self):
        self.data["tree_restored"] = False
        with self.assertRaises(ValueError):
            verify(self.data)
