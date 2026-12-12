import unittest

from .coverage import classify


class CoverageTests(unittest.TestCase):
    def test_missing_hour_is_unobserved(self):
        publication = "2021-10-22T12:15:21.378Z"
        result = classify("0.7.29", publication, {4: 5}, [])
        self.assertEqual(result["status"], "publication_hour_missing_from_index")
        self.assertIsNone(result["nominal_lead_ms"])

    def test_tag_evidence_needs_version_and_strict_order(self):
        publication = "2021-04-10T14:42:47.159Z"
        rows = [{"ref": "0.7.28", "event_utc": "2021-04-10T14:42:47Z"},
                {"ref": "0.7.27", "event_utc": "2021-04-10T14:42:14Z"}]
        result = classify("0.7.28", publication, {14: 20}, rows)
        self.assertEqual(result["status"], "no_unique_prior_tag_in_visible_records")
        rows.append({"ref": "0.7.28", "event_utc": "2021-04-10T14:42:14Z"})
        self.assertEqual(classify("0.7.28", publication, {14: 20}, rows)["nominal_lead_ms"], 33159)
