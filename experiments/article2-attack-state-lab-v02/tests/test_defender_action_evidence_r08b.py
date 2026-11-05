"""Protected context availability checks, not measured estimator quality."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import defender_action_evidence_r08b as actions
import enterprise_features_r08b as features
import test_enterprise_features_r08b as fixture_module


def encoded(value): return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
def sha(raw): return hashlib.sha256(raw).hexdigest()


class DefenderActionEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): fixture_module.EnterpriseFeaturesR08bTests.setUpClass()
    @classmethod
    def tearDownClass(cls): fixture_module.EnterpriseFeaturesR08bTests.tearDownClass()

    def capsule(self, directory, *, received=100, end=90, status="applied", empty=False, clock="fixture-clock"):
        root = Path(directory); root.mkdir(exist_ok=True)
        record = {"action_id": "change-1", "target_scope_id": "DMZ", "reference_clock_id": clock,
            "effective_interval_epoch": [end-1, end], "status": status, "kind": "address_change",
            "old_infrastructure_version": "v1", "new_infrastructure_version": "v2", "outcome_refs": ["a"*64]}
        ledger = b"" if empty else encoded(record)+b"\n"
        enrolled = {"schema_version": 1, "kind": "root_ssh_operator_defender_context_r08b", "reference_clock_id": clock,
            "transport": {"route": ["fixture-controller"], "host_key_fingerprints": {"fixture-controller": "fixture-enrolled-key"}, "agent_forwarding": False},
            "trust_assumption": "operator_and_controller_root_trusted_no_remote_attestation"}
        capture = {"schema_version": 1, "kind": "root_operator_defender_ledger_prefix_r08b",
            "source_path": "/root/lab02-defender-actions-r08b/actions.jsonl", "source_uid": 0, "source_mode": 384,
            "source_device": 1, "source_inode": 2, "source_read_before_epoch_ns": 1, "source_read_after_epoch_ns": 2,
            "source_prefix_sha256": sha(ledger), "raw_ledger_base64": base64.b64encode(ledger).decode()}
        files = {"enrollment.json": encoded(enrolled), "reader.py": actions.reader_source(), "capture.json": encoded(capture)}
        for name, raw in files.items(): (root/name).write_bytes(raw)
        manifest = {"schema_version": 1, "kind": "pinned_operator_defender_context_r08b", "protocol_sha256": actions.PROTOCOL_SHA256,
            "enrollment": {"path": "enrollment.json", "sha256": sha(files["enrollment.json"])},
            "source_code": {"path": "reader.py", "sha256": sha(files["reader.py"])},
            "capture": {"path": "capture.json", "sha256": sha(files["capture.json"])},
            "receipt": {"reference_clock_id": clock, "reference_before_epoch": received-.01, "reference_received_epoch": received,
                "collector_before_monotonic_ns": 0, "collector_received_monotonic_ns": 10000000}}
        raw = encoded(manifest); (root/"manifest.json").write_bytes(raw)
        return root, sha(raw), {"enrollment_sha256": manifest["enrollment"]["sha256"], "source_code_sha256": manifest["source_code"]["sha256"]}

    def test_no_untyped_or_mutable_ledger(self):
        with self.assertRaises(ValueError): actions.AdmittedDefenderActions({})
        with tempfile.TemporaryDirectory() as directory:
            root, pin, options = self.capsule(directory)
            admitted = actions.load_defender_actions(root, pin, **options)
            with self.assertRaises(AttributeError): admitted._data = b"{}"
            (root/"capture.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "independent pin"): actions.load_defender_actions(root, pin, **options)

    def test_future_success_refused_but_unknown_plan_not_promoted(self):
        with tempfile.TemporaryDirectory() as directory:
            root, pin, options = self.capsule(directory, end=101)
            with self.assertRaisesRegex(ValueError, "future successful"): actions.load_defender_actions(root, pin, **options)
        with tempfile.TemporaryDirectory() as directory:
            root, pin, options = self.capsule(directory, end=101, status="unknown")
            self.assertIsInstance(actions.load_defender_actions(root, pin, **options), actions.AdmittedDefenderActions)

    def test_receipt_availability_and_missing_reaction_capabilities(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = fixture_module.EnterpriseFeaturesR08bTests(methodName="runTest")
            source = Path(directory)/"source"; source.mkdir()
            batch = fixture.batch(source)
            rows = features.prepare_entity_windows(batch)
            self.assertTrue(rows)
            epoch = min(r["run_start_epoch"]+r["model_asof_s"] for r in rows)
            clock = rows[0]["reference_clock_id"]
            root, pin, options = self.capsule(Path(directory)/"before", received=epoch-.1, end=epoch-1, clock=clock)
            admitted = actions.load_defender_actions(root, pin, **options)
            result = admitted.features_for(batch, rows)
            self.assertTrue(any(r["features"]["time_since_known_change"] is not None for r in result))
            self.assertTrue(all(all(r["features"][name] is None for name in actions.NAMES[1:]) for r in result))
            root, pin, options = self.capsule(Path(directory)/"late", received=epoch+100, end=epoch-1, clock=clock)
            late = actions.load_defender_actions(root, pin, **options).features_for(batch, rows)
            self.assertTrue(all(all(v is None for v in r["features"].values()) for r in late))
            self.assertTrue(all(not r["diagnostics"]["ledger_available"] for r in late))

    def test_cannot_rebind_asof_scope_or_projection(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)/"source"; source.mkdir()
            batch = fixture_module.EnterpriseFeaturesR08bTests(methodName="runTest").batch(source)
            rows = features.prepare_entity_windows(batch); clock = rows[0]["reference_clock_id"]
            root, pin, options = self.capsule(Path(directory)/"actions", clock=clock)
            admitted = actions.load_defender_actions(root, pin, **options)
            changed = copy.deepcopy(rows); changed[0]["model_asof_s"] += 20
            with self.assertRaisesRegex(ValueError, "exact protected entity"): admitted.features_for(batch, changed)


if __name__ == "__main__": unittest.main()
