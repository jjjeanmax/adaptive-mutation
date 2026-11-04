"""Source-version preflight tests; no real key, SSH, clock or traffic."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1] / "deployment/native-state-sensor"
sys.path.insert(0, str(SOURCE))
import native_pilot_operator as pilot


class NativePilotSourceVersionTests(unittest.TestCase):
    def test_exact_reviewed_live_matrix_is_separate_from_current_offline_converter(self):
        matrix, history = pilot.approved_live_source_matrix()
        self.assertEqual(matrix, pilot.APPROVED_LIVE_SOURCE_MATRIX)
        self.assertEqual(matrix["evidence.py"], pilot.INITIAL_SOURCE_MATRIX["evidence.py"])
        self.assertEqual(matrix["collector.py"], pilot.INITIAL_SOURCE_MATRIX["collector.py"])
        self.assertNotEqual(matrix["service.py"], pilot.INITIAL_SOURCE_MATRIX["service.py"])
        self.assertNotEqual(matrix["evidence.py"], hashlib.sha256((SOURCE / "evidence.py").read_bytes()).hexdigest())
        self.assertEqual(set(history), {"initial_install", "service_only_update"})

    def test_unreviewed_history_or_arbitrary_revision_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "update.json"
            raw = pilot.SERVICE_HISTORY.read_bytes()
            path.write_bytes(raw.replace(pilot.APPROVED_LIVE_SOURCE_MATRIX["service.py"].encode(), b"f" * 64))
            with self.assertRaisesRegex(ValueError, "unreviewed_native_live_source_history"):
                pilot.approved_live_source_matrix(service_path=path)
        observed = {"asset_id": "DMZ", "source_sha256": dict(pilot.APPROVED_LIVE_SOURCE_MATRIX)}
        observed["source_sha256"]["service.py"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "unknown_live_native_source_before_traffic"):
            pilot.verify_live_source_result("DMZ", observed, pilot.APPROVED_LIVE_SOURCE_MATRIX)

    def test_unknown_live_hash_stops_full_operator_before_capture_or_stimulus(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); here = root / "native"; (here / "validation").mkdir(parents=True)
            for name in pilot.SOURCE_NAMES:
                (here / name).write_text("# offline source fixture\n")
            lab = root / "lab"; operator = lab / "deployment/eve-ng-operator"
            (operator / "validation").mkdir(parents=True)
            (operator / "stage_native_client_console.py").write_text("# never executed\n")
            (operator / "validation/native-client-stage-20261104.json").write_text(json.dumps({"source_sha256": {"service.py": "a" * 64}}))
            action = Mock()
            helper = SimpleNamespace(run_native_actions=action)
            clocks = SimpleNamespace(operator_wall_ns=Mock(return_value=1700000000000000000))
            modules = {"native_pilot_users_helper": helper, "native_pilot_clock_reference": clocks,
                       "native_pilot_evidence_check": SimpleNamespace()}
            def imported(name, path): return modules[name]
            class Client:
                def __init__(self): self.transport = SimpleNamespace(open_channel=Mock(return_value=object()))
                def connect(self, *args, **kwargs): pass
                def get_transport(self): return self.transport
                def close(self): pass
                def exec_command(self, *args, **kwargs): raise AssertionError("no clock/capture exec allowed after unknown source")
            unknown = dict(pilot.APPROVED_LIVE_SOURCE_MATRIX); unknown["evidence.py"] = "f" * 64
            fake_paramiko = SimpleNamespace(Ed25519Key=SimpleNamespace(from_private_key_file=Mock(return_value=object())))
            with patch.dict(sys.modules, {"paramiko": fake_paramiko}), \
                 patch.dict(pilot.os.environ, {"LAB02_EVE_OPERATOR_PASSWORD": "test-only-not-a-credential"}), \
                 patch.object(pilot, "HERE", here), patch.object(pilot, "LAB", lab), \
                 patch.object(pilot, "RAW_BASE", root / "raw"), patch.object(pilot, "CONTROL_BASE", root / "control"), \
                 patch.object(pilot, "imported", side_effect=imported), \
                 patch.object(pilot, "pinned_client", side_effect=Client), \
                 patch.object(pilot, "root_command", return_value=json.dumps({"asset_id": "DMZ", "source_sha256": unknown}).encode()) as read, \
                 patch.object(pilot, "ClockChannel") as clock_channel:
                receipt = pilot.run()
            result = json.loads(receipt.read_text())
            self.assertEqual(result["status"], "failed_preserved")
            self.assertEqual(result["failed_phase"], "connect_and_verify_frozen_producers")
            self.assertEqual(result["error_class"], "ValueError")
            self.assertFalse(result["stimulus_attempted"])
            action.assert_not_called(); clock_channel.assert_not_called()
            self.assertEqual(read.call_count, 1)
            self.assertEqual(list((root / "raw").rglob("raw-capture.json")), [])


if __name__ == "__main__":
    unittest.main()
