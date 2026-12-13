import copy
import importlib.util
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).parent
loader = importlib.util.spec_from_file_location("tanstack_audit", ROOT / "audit.py")
audit = importlib.util.module_from_spec(loader)
loader.loader.exec_module(audit)


class ReleaseTaskBindingTest(unittest.TestCase):
    def setUp(self):
        self.saved = json.loads((ROOT / "result.json").read_text(encoding="utf-8"))

    def test_selected_job_resolves_overlapping_attempts(self):
        rows = copy.deepcopy(self.saved["releases"])
        self.assertEqual(audit.evaluate(rows), self.saved["summary"])
        self.assertEqual(rows, self.saved["releases"])
        affected = next(row for row in rows if row["version"] == "1.161.9")
        self.assertEqual(affected["overlapping_attempts_by_job_id"], [75429692202, 75430579447])
        self.assertEqual(affected["overlapping_jobs_by_job_id"], [75429692202])

    def test_receipt_at_uncertain_job_boundary_fails_comparison(self):
        row = self.saved["releases"][0]
        row["received_at"] = row["attempt"]["job_completed_at"]
        with self.assertRaisesRegex(ValueError, "Timestamp resolution"):
            audit.evaluate([row])
