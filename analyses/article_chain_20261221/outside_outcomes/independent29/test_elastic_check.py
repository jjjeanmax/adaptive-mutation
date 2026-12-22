"""Tests for a public host-level summary, without event-level data."""
import json
import unittest

import elastic_check as source


class PublicSummary(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((source.HERE / "aggregates.json").read_text(encoding="utf-8"))

    def test_visit_bounds_are_not_intervention_outcomes(self):
        result = source.audit(self.data)
        self.assertEqual(result["conditional_visits_with_recorded_denial"], [4, 12])
        self.assertEqual(result["by_host_status"]["denial_recorded"],
                         {"hosts": 4, "visits": 12, "minutes": 758})
        self.assertEqual(result["by_host_status"]["no_denial_recorded"],
                         {"hosts": 4, "visits": 18, "minutes": 1456})
        for key in ("protective_effect", "task_phase_accuracy", "timely_phase_accuracy"):
            self.assertIsNone(result[key])

    def test_peak_hour_is_one_host_only(self):
        peak = source.audit(self.data)["one_peak_hour"]
        self.assertEqual(peak["missing_tag"], 900)
        self.assertEqual(peak["explicit_tag_only_ceiling"], [1092, 1992])
        self.data["peak_hour"] = [1993, 1992]
        with self.assertRaisesRegex(ValueError, "peak counts"):
            source.audit(self.data)

    def test_totals_and_schema(self):
        self.data["hosts"][0][1] += 1
        with self.assertRaisesRegex(ValueError, "totals"):
            source.audit(self.data)
        self.data["columns"].append("Task ID")
        with self.assertRaisesRegex(ValueError, "schema"):
            source.audit(self.data)

    def test_projection_and_changed_denial_semantics(self):
        tags = "".join("<th>{}</th>".format(s) for s in source.HEADERS)
        html = ("four suspected agentic attack sessions. gap between consecutive alerts exceeded 30 minutes. "
                "30 visits accounted for 36 hours and 54 minutes. No host isolation was recorded. "
                "At the peak hour on one IIS host, 1,092 of 1,992 behavior alerts carried an ID. "
                f"<table><tr>{tags}</tr><tr><td>redacted</td><td>19h 32m</td>"
                "<td>10</td><td>No behavior denies</td></tr></table>")
        self.assertEqual(source.extract(html)["hosts"], [[1172, 10, False]])
        self.assertNotIn("redacted", json.dumps(source.extract(html)))
        with self.assertRaisesRegex(ValueError, "host row"):
            source.extract(html.replace("No behavior denies", "Unknown"))
        with self.assertRaisesRegex(ValueError, "study scope"):
            source.extract(html.replace("30 minutes", "15 minutes"))


if __name__ == "__main__":
    unittest.main()
