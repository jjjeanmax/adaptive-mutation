from unittest import TestCase

if __package__:
    from .pokegent import analyze, load, review
else:
    from pokegent import analyze, load, review


class PublicRecords(TestCase):
    def setUp(self):
        self.data = load()
        self.requests = {p["number"]: p for p in self.data["requests"]}

    def test_integration_of_earlier_revision_and_restore(self):
        result = analyze(self.data)["side_branch_655"]
        self.assertNotEqual(self.requests[655]["head"], self.data["objects"][1]["sha"])
        self.assertFalse(result["merged_to_main"])
        self.assertEqual(result["integrated_files"], 13)
        self.assertTrue(result["tree_restored"])
        self.assertEqual(result["before_git"], {"opinion": "CHANGES_REQUESTED", "lead_s": 38})
        self.assertEqual(result["before_reference"]["lead_s"], 55)
        self.assertEqual(result["git_interval_s"], 415)
        self.assertEqual(result["references_interval_s"], 418)
        self.assertEqual(result["reference_minus_git_s"], [17, 20])

    def test_registered_merge_and_review(self):
        rows = analyze(self.data)["ordinary_merges"]
        self.assertEqual(len(rows), 9)
        for state, numbers in [
            ("APPROVED", [626, 853]),
            ("CHANGES_REQUESTED", [768, 770, 771, 841]),
            ("UNKNOWN", [842, 843, 855]),
        ]:
            for n in numbers:
                self.assertEqual(rows[n]["before_git"]["opinion"], state)
                self.assertEqual(rows[n]["before_merge"]["opinion"], state)
        self.assertEqual(rows[626]["before_merge"]["lead_s"], 12)
        self.assertEqual(rows[853]["before_merge"]["lead_s"], 263)
        self.assertIsNone(rows[855]["before_merge"]["lead_s"])

    def test_similar_changes_do_not_transfer_approval(self):
        self.assertEqual(analyze(self.data)["pair_853_855"], {
            "files": 2, "equal_normalized_changes": 2, "equal_merged_blobs": 0,
            "different_branches": True, "same_merging_app": True,
        })
        self.requests[855]["reviews"] = self.requests[853]["reviews"]
        self.assertEqual(analyze(self.data)["ordinary_merges"][855]["before_merge"]["opinion"],
                         "UNKNOWN")

    def test_only_exact_revision_before_cutoff(self):
        p = self.requests[626]
        approval = p["reviews"][-1]
        self.assertEqual(review(p, p["head"], approval["at"])["opinion"], "UNKNOWN")
        approval["same_author"] = True
        self.assertEqual(review(p, p["head"], p["merged"])["opinion"], "UNKNOWN")
        approval["same_author"] = False
        p["reviews"].append(dict(approval, state="CHANGES_REQUESTED"))
        self.assertEqual(review(p, p["head"], p["merged"])["opinion"], "CONFLICT")

    def test_post_hoc_comment_cannot_change_review(self):
        expected = analyze(self.data)
        self.data["reports"][-1]["finding"] = "approved"
        self.assertEqual(analyze(self.data), expected)
        self.data["reports"][-1]["at"] = self.requests[855]["merged"]
        with self.assertRaisesRegex(ValueError, "not later"):
            analyze(self.data)

    def test_reference_link_is_mandatory(self):
        self.data["timeline"][0]["sha"] = self.requests[655]["head"]
        with self.assertRaisesRegex(ValueError, "reference"):
            analyze(self.data)

    def test_merged_revision_must_be_verified(self):
        self.requests[853]["head"] = self.requests[855]["head"]
        with self.assertRaisesRegex(ValueError, "parents"):
            analyze(self.data)

    def test_undo_requires_exact_tree_restore(self):
        self.data["objects"][3]["tree"] = self.data["objects"][2]["tree"]
        with self.assertRaisesRegex(ValueError, "restored"):
            analyze(self.data)

    def test_merged_blob_mismatch(self):
        entries = self.requests[855]["object"]["entries"]
        entries[next(iter(entries))]["blob"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "merged files"):
            analyze(self.data)
