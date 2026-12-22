"""Offline checks for aggregate bounds. Inputs are artificial or counts only."""
import json
import unittest
from unittest.mock import patch
from io import BytesIO

import cloud_check as c


def row(role, code=None, domain="opaque-domain"):
    event = dict(eventSource=domain, eventName="opaque-operation", label=role,
                 private="opaque-value")
    if code is not None:
        event["errorCode"] = code
    return event


class OverlapTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((c.HERE / "aggregates.json").read_text(encoding="utf-8"))

    def test_pinned_aggregate(self):
        result = c.audit(self.data)
        self.assertAlmostEqual(result["phi"], 0.2932695145652371)
        for key, expected in zip(c.MODES, [(309, 37, 683, 416, 114),
                                           (408, 23, 288, 121, 60),
                                           (446, 21, 275, 118, 54)]):
            trial = result[key]
            self.assertEqual(tuple(trial[k] for k in ("cells", "shared_cells", "shared_attacker",
                                                      "shared_staff", "min_errors")), expected)

    def test_error_distinguishes_some_cases_only(self):
        rows = [row("attacker"), row("staff", "opaque-one"), row("staff", "opaque-two"),
                row("attacker", "opaque-three"), row("responder")]
        data = c.project(rows)
        self.assertNotIn("opaque", json.dumps(data))
        self.assertEqual([c.bounds(data["groups"][m])["min_errors"] for m in c.MODES], [2, 1, 0])
        self.assertEqual(data["with_error"], {"attacker": 1, "staff": 2})
        self.assertEqual(c.project(reversed(rows)), data)

    def test_domain_and_irreducible_tie(self):
        data = c.project([row("staff"), row("attacker"), row("staff", domain="other")])
        r = c.bounds(data["groups"]["operation_error_code"])
        self.assertEqual((r["cells"], r["shared_cells"], r["min_errors"]), (2, 1, 1))

    def test_ambiguous_or_unidentified_rows_fail(self):
        for event in (row("other"), row("attacker", ""), row("staff", domain=""),
                      dict(row("staff"), errorMessage="opaque")):
            with self.assertRaises(ValueError):
                c.project([event])

    def test_reject_inconsistent_counts(self):
        self.data["groups"]["operation"]["tie"][1] += 1
        with self.assertRaisesRegex(ValueError, "majority"):
            c.audit(self.data)

    def test_only_pinned_source(self):
        with patch.object(c, "urlopen", return_value=BytesIO(b"wrong")):
            with self.assertRaisesRegex(ValueError, "archive mismatch"):
                c.online()


if __name__ == "__main__":
    unittest.main()
