import unittest

from .audit import analyze


class ObservabilityAuditTest(unittest.TestCase):
    def test_equal_observations_and_different_outcomes(self):
        rows = [
            {"method": " get ", "rsp_status": 204, "Label": "Attack", "rule_name": "A"},
            {"method": "GET", "rsp_status": "200", "Label": "Non-Attack", "rule_name": "B"},
            {"method": "GET", "rsp_status": 403, "Label": "Attack"},
            {"method": "GET", "rsp_status": 700, "Label": "Non-Attack"},
            {"method": None, "Label": "Attack"},
            {"method": "  ", "Label": "Non-Attack"},
            {"method": "other", "Label": "Attack"},
        ]
        result = analyze(rows)
        self.assertEqual(result["excluded_method"], {"missing_or_null": 1, "empty": 1, "unsupported": 1})
        self.assertEqual(result["recognized_method_without_valid_response_status"], 1)
        self.assertEqual(result["method_all_eligible"]["minimum_forced_errors"], 2)
        self.assertEqual(result["method_status_complete_subset"]["rows"], 3)
        joint = result["method_and_status_class_complete_subset"]
        self.assertEqual(joint["rows"], 3)
        self.assertEqual(joint["minimum_forced_errors"], 1)
        self.assertEqual(joint["inputs_with_both_labels"], 1)
        self.assertEqual(joint["maximum_forced_correct"], 2)

    def test_unknown_label_is_not_silently_excluded(self):
        with self.assertRaises(ValueError):
            analyze([{"method": None, "Label": "Other"}])
