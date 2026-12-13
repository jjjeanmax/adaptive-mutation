import json
import unittest

from .check import HERE, analyze, replay_releases


class ProductionReleaseControl(unittest.TestCase):
    def setUp(self):
        stored = json.loads((HERE / "result.json").read_bytes())
        self.data = stored["evidence"]
        self.summary = stored["summary"]

    def test_only_invocation_and_record_identity_reach_the_observer(self):
        inputs = [{key: row[key] for key in ("invocation", "rekor_index")}
                  for row in self.data["releases"]]
        self.assertEqual(replay_releases(inputs), replay_releases(self.data["releases"]))
        rows = replay_releases(inputs)
        self.assertEqual(len(rows), 8)
        self.assertEqual([len(p["evidence_ids"]) for p in rows], [0, 1] * 4)
        self.assertTrue(all(p["issued_ns"] is None and not p["work_evidence_used"] for p in rows))
        self.assertEqual(len({p["evidence_ids"][0] for p in rows if p["evidence_ids"]}), 4)

    def test_replay_matches_archived_measurement(self):
        self.assertEqual(analyze(self.data), self.summary)
        self.assertEqual(self.summary["post_receipt_all_six"], 4)
        self.assertEqual(self.summary["affected_releases_marked_routine_by_provenance_only_baseline"], 2)
        self.assertIsNone(self.summary["phase_accuracy"])

    def test_duplicate_release_attempt_is_rejected(self):
        first, second, *_ = self.data["releases"]
        second["invocation"] = first["invocation"]
        with self.assertRaises(ValueError):
            analyze(self.data)
