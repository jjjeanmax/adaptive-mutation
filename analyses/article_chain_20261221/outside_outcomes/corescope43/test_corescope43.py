import json
from unittest import TestCase

from corescope43 import SNAPSHOT, verify


class CoreScope(TestCase):
    def setUp(self):
        self.data = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
        self.a, self.b, self.c = self.data["merges"]

    def test_times_and_delayed_correction(self):
        v = verify(self.data)
        self.assertEqual((v["revert_after_s"], v["reapply_after_revert_s"]), (437, 32043))
        self.assertEqual((v["review_before_s"], v["initial_note_after_revert_s"]), (117, 135))
        self.assertEqual(v["corrections_after_revert_s"], [377, 378])

    def test_successes_on_same_revision_include_retries(self):
        checks = verify(self.data)["checks"]
        self.assertEqual([r["before"] for r in checks], [3, 0, 3])
        self.assertEqual([list(r["success_offset_s"].values()) for r in checks],
                         [[-10225, -8989, -8929], [1357, 2608, 2657], [-1410, -77, -25]])

    def test_cut_is_strict(self):
        self.c["checks"][0]["end"] = self.c["merged"]
        self.c["checks"][1]["result"] = "skipped"
        v = verify(self.data)["checks"][2]
        self.assertEqual(v["before"], 1)
        self.assertIsNone(v["success_offset_s"]["e2e"])

    def test_distinct_path_and_tree_endpoints(self):
        result = verify(self.data)
        self.assertEqual(result["path_counts"], [2, 2, 2])
        self.assertEqual(result["intersection"], 2)
        self.assertEqual(result["reverted_paths"], 2)
        self.assertTrue(result["original_tree_restored"])
        self.assertEqual(result["intervening_changes"], 1)
        self.assertEqual(result["exact_reapplications"], 1)
        self.assertFalse(result["first_merge_tree_repeated"])

    def test_disjoint_change_does_not_count_as_restoration(self):
        trees = self.data["snapshots"]
        trees[self.c["merge"]]["entries"][0] = trees[self.c["first"]]["entries"][0]
        result = verify(self.data)
        self.assertEqual(result["intersection"], 1)
        self.assertEqual(result["exact_reapplications"], 0)

    def test_mixed_revisions_and_reused_checks(self):
        self.b["checks"][0]["id"] = self.a["checks"][0]["id"]
        with self.assertRaisesRegex(ValueError, "repeated"):
            verify(self.data)
        self.b["head"] = self.a["head"]
        with self.assertRaisesRegex(ValueError, "wrong merge"):
            verify(self.data)

    def test_corrupt_tree(self):
        trees = self.data["snapshots"]
        trees[self.b["merge"]]["entries"][0] = trees[self.a["merge"]]["entries"][0]
        with self.assertRaisesRegex(ValueError, "same tree"):
            verify(self.data)
