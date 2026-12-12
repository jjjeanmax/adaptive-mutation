import csv
import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from .audit import audit, summarize


class SpediaAuditTests(unittest.TestCase):
    def test_exact_strata_disjoint_pairs_and_ambiguous_event_ids(self):
        source = io.StringIO()
        writer = csv.writer(source)
        writer.writerow("id Activity Action Anomaly Filename Path User Agent_name".split())
        for event, activity, label, name, path, user in (
            ("1", "file", "0", "a", "p", "u"),
            ("2", "file", "0", "a", "p", "v"),
            ("2", "file", "1", "a", "p", "v"),
            ("4", "file", "1", "a", "n/a", "v"),
            ("5", "file", "1", "A", "p", "u"),
            ("", "other", "0", "a", "p", "u"),
        ):
            writer.writerow([event, activity, "File accessed", label, name, path, user, "h"])
        source.seek(0)
        result = summarize(source)
        self.assertEqual(result["population_rows"], {"0": 3, "1": 3})
        self.assertEqual(result["file_access_rows"], {"0": 2, "1": 3})
        self.assertEqual(result["all_event_ids"]["missing_rows"], 1)
        self.assertEqual(result["file_access_event_ids"]["ids_in_both_classes"], 1)
        matches = result["file_access_matches"]
        self.assertEqual(matches["Filename"]["distinct_keys"], 2)
        self.assertEqual(matches["Filename"]["max_disjoint_pairs"], 2)
        strict = matches["Filename+Path+User+Agent_name"]
        self.assertEqual(strict["usable_rows"], 4)
        self.assertEqual(strict["max_disjoint_pairs"], 1)
        self.assertEqual(strict["keys_in_both_classes"], 1)

    def test_unpinned_file_is_rejected(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "changed.csv"
            path.write_bytes(b"unexpected")
            with self.assertRaisesRegex(ValueError, "pinned"):
                audit(path)
