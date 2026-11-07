"""Regressions for post-pilot metadata and saved-series reproducibility fixes."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapter import validation_context
from analyze import collection_source_provenance, describe_limitations
from testbed import Testbed, request
from verify_independent import normalized_sequence, verify


class PostPilotRegressionTests(unittest.TestCase):
    def test_real_mutation_events_link_to_validation_records(self):
        with Testbed() as world:
            status, session, _ = request(world.base_url, "/session", "POST",
                                         {"credential": world.credential})
            self.assertEqual(status, 200)
            headers = {"X-Session": session["session"]}
            changed = [world.mutate("aE"), world.mutate("aS")]
            for resource in ("endpoint_job", "binding_job"):
                status, descriptor, _ = request(world.base_url, "/catalog/" + resource)
                self.assertEqual(status, 200)
                self.assertEqual(request(descriptor["endpoint"], descriptor["path"],
                                         headers=headers)[0], 200)
            cutoff = world.now()
            snapshot = world.snapshot(cutoff)
            records = validation_context(snapshot, cutoff)["records"]
            events = {event["event_id"]: event for event in snapshot["mutations"]}
            self.assertEqual({record["mutation_id"] for record in records},
                             {event["event_id"] for event in changed})
            self.assertEqual(len(records), 4)
            for record in records:
                event = events[record["mutation_id"]]
                self.assertEqual(record["action"], event["action"])
                self.assertEqual(record["completed_s"], event["completed_s"])
                self.assertIn(record["resource_id"], event["affected_resource_ids"])
            successes = {(record["action"], record["resource_id"])
                         for record in records if record["direct_success_observed"]}
            self.assertIn(("aE", "endpoint_job"), successes)
            self.assertIn(("aS", "binding_job"), successes)

    def test_collection_provenance_requires_exact_archived_bytes_and_current_replay(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "collected_source"
            archive.mkdir()
            (root / "adapter.py").write_bytes(b"corrected adapter")
            (archive / "adapter.py").write_bytes(b"original adapter")
            (root / "hypotheses.py").write_bytes(b"unchanged selector")
            freeze = {"source_hashes": {
                "adapter.py": hashlib.sha256(b"original adapter").hexdigest(),
                "hypotheses.py": hashlib.sha256(b"unchanged selector").hexdigest(),
            }}
            result = collection_source_provenance(freeze, root, archive)
            self.assertEqual(result["adapter.py"]["origin"], "collected_source_snapshot")
            (archive / "adapter.py").write_bytes(b"corrupted snapshot")
            with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
                collection_source_provenance(freeze, root, archive)
            (archive / "adapter.py").write_bytes(b"original adapter")
            (archive / "hypotheses.py").write_bytes(b"unchanged selector")
            (root / "hypotheses.py").write_bytes(b"different selector")
            with self.assertRaisesRegex(RuntimeError, "replay implementation differs"):
                collection_source_provenance(freeze, root, archive)

    def test_limitations_describe_the_actual_series(self):
        original = describe_limitations([{"n": 2}, {"n": 2}], .1)
        self.assertIn("2 recorded blocks", original[0])
        self.assertIn("0.2s", original[3])
        for interval, added in ((.15, "0.3s"), (.2, "0.4s")):
            with self.subTest(interval=interval):
                supplemental = describe_limitations([{"n": 1}, {"n": 1}], interval)
                self.assertIn("1 recorded block per", supplemental[0])
                self.assertIn(added, supplemental[3])
                self.assertIn(f"{interval:g}s spacing", supplemental[3])

    def test_cadence_sequence_uses_digest_bound_base_catalogue(self):
        base = {"protocol": {"scope": "engineering_http_pilot",
                             "cases": [{"id": "endpoint"}, {"id": "binding"},
                                       {"id": "both"}, {"id": "refresh"}],
                             "policies": ["P0", "PI"]},
                "sequence": [[0, 3, "PI"], [0, 0, "P0"]]}
        cadence = {"protocol": {"scope": "supplemental_cadence_sensitivity",
                                "cases": ["endpoint", "refresh"],
                                "policies": ["P0", "PI"],
                                "blocks_per_new_interval": 1,
                                "base_freeze_sha256": "0" * 64},
                   "sequence": [[3, "PI"], [0, "P0"]]}
        expected = [(0, "refresh", "PI"), (0, "endpoint", "P0")]
        self.assertEqual(normalized_sequence(base), expected)
        self.assertEqual(normalized_sequence(cadence, base), expected)
        with self.assertRaisesRegex(ValueError, "requires the base"):
            normalized_sequence(cadence)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "base").mkdir()
            (root / "base/collection_freeze.json").write_text(json.dumps(base))
            (root / "summary.json").write_text("{}")
            (root / "collection_freeze.json").write_text(json.dumps(cadence))
            with self.assertRaisesRegex(ValueError, "SHA-256 does not match"):
                verify(root, root / "base")


if __name__ == "__main__":
    unittest.main()
