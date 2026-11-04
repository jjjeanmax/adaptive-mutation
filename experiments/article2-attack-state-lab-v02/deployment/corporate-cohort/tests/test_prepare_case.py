"""Offline private temporary fixtures; no actual capture or operator imports."""
import copy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch
import uuid

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("case_preparation_fixture", HERE/"prepare_case.py")
prepare = importlib.util.module_from_spec(spec);spec.loader.exec_module(prepare)


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory();self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name).resolve();self.control = self.root/"control";self.control.mkdir()
        self.profile = self.root/"public-profile.json"
        prepare.write(self.profile, {"native_authorization_contract": {"issuer_id": "fixture-authority", "public_key_sha256": "a"*64}})

    def fixture(self):
        plan = {"schema_version": 1, "kind": "operator_case_plan_not_estimator_input_or_observed_truth", "case_id": "tr-01", "partition": "train",
            "fixed_control_mode": "normal", "channel": "http", "actual_principal_to_authenticate": "emp_tr", "source_identity_group": ["emp_tr"],
            "planned_state_if_independent_audit_confirms": 0, "native_actions": [], "scheduled_start_epoch": 100.}
        original = (json.dumps(plan, sort_keys=True, indent=2)+"\n").encode()
        (self.control/"operator-case-plan-not-observed-truth.json").write_bytes(original.replace(b"\n", b"\r\n"))
        prepare.write(self.control/"stimulus-interval-not-observed-truth.json", {"reference_before_epoch": 110., "reference_received_epoch": 111.})
        prepare.write(self.control/"client-control-not-observation.json", {"status": "cohort_sequence_completed"})
        capture = self.root/"capture";capture.mkdir();prepare.write(capture/"manifest.json", {"reference_received_epoch": 115.})
        report = {"schema_version": 1, "kind": "operator_case_control_not_observed_truth", "status": "original_case_captures_complete",
            "case_id": "tr-01", "case_uuid": str(uuid.UUID(int=10)), "control_root": str(self.control), "publication_manifest_sha256": "b"*64,
            "ground_truth_created": False, "model_fitted": False, "run_start_reference_epoch": 100., "case_plan_sha256": prepare.sha(original),
            "captures": [{"channel": "http", "phase": "final", "capture_path": str(capture), "manifest_path": str(capture/"manifest.json"),
                "manifest_sha256": prepare.sha((capture/"manifest.json").read_bytes()), "reference_received_epoch": 115.}]}
        prepare.write(self.control/"receipt.json", report)
        return report

    def test_windows_private_plan_copy_checks_exact_original_lf_pin_without_edit(self):
        report = self.fixture();path = self.control/"operator-case-plan-not-observed-truth.json";original = path.read_bytes();pins = {}
        plan, _, index, _, kind = prepare._inputs(report, self.control, self.profile, prepare.sha(self.profile.read_bytes()), {"producer_sources": {}}, pins)
        self.assertEqual(kind, prepare.annotation.HTTP_KIND);self.assertEqual(index["reference_epoch"], 100.)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(pins[path.name], prepare.sha(original));self.assertEqual(pins["protected_publication_case_plan"], report["case_plan_sha256"])
        self.assertNotEqual(pins[path.name], pins["protected_publication_case_plan"])
        changed = dict(plan, actual_principal_to_authenticate="emp_va")
        path.write_bytes(prepare.annotation.encoded(changed))
        with self.assertRaisesRegex(ValueError, "association"):
            prepare._inputs(report, self.control, self.profile, prepare.sha(self.profile.read_bytes()), {}, {})

    def test_failed_or_unpinned_control_never_copies_profile_or_creates_output(self):
        report = self.fixture();report["status"] = "failed_or_refused_preserved"
        path = self.control/"receipt.json";path.write_bytes(prepare.annotation.encoded(report));output = self.root/"unused"
        with self.assertRaises(ValueError):prepare._prepare_case(path, prepare.sha(path.read_bytes()), profile=self.root/"does-not-exist", profile_sha256="a"*64, output=output)
        self.assertFalse(output.exists())
        with self.assertRaisesRegex(ValueError, "explicit original"):
            prepare._control(path, None)

    def test_failure_retains_new_private_output_and_original_inputs(self):
        self.fixture();path = self.control/"receipt.json";before = path.read_bytes();output = self.root/"retained"
        with patch.object(prepare, "_inputs", side_effect=ValueError("fixture_refusal")), self.assertRaises(ValueError):
            prepare._prepare_case(path, prepare.sha(before), profile=self.profile, profile_sha256=prepare.sha(self.profile.read_bytes()), output=output)
        self.assertEqual((output/"profile.json").read_bytes(), self.profile.read_bytes());self.assertTrue((output/"preparation-failure.json").is_file())
        self.assertFalse((output/"entry.json").exists());self.assertEqual(path.read_bytes(), before)

    def test_empty_idle_native_journal_is_allowed_only_with_reserved_empty_digest(self):
        prepared = self.root/"native";prepared.mkdir();(prepared/"idle-journal.jsonl").write_bytes(b"")
        with self.assertRaises(ValueError):prepare.read(prepared/"idle-journal.jsonl", prepare.sha(b""))
        assessment = SimpleNamespace(available=True, to_dict=lambda: {"principal_id": "qa_tr"})
        admission = SimpleNamespace(assessments_by_event={"e": assessment}, provenance={"events": {"e": {"actual_transport_assessment": {"principal_id": "dmz_svc_tr"}, "original_actor_certificate_sha256": "a"*64}}})
        manifest = {"captures": [{"manifest_sha256": "b"*64}], "sources": [{"raw_files": {"journal.jsonl": "idle-journal.jsonl"}}], "files_sha256": {"idle-journal.jsonl": prepare.sha(b"")}}
        loaded = ([{"family_id": "actual-family"}], {}, SimpleNamespace(facts=[{"session_id": "server-sid"}]), manifest, admission)
        groups = prepare._groups({"case_id": "tr-05", "source_identity_group": ["qa_tr", "dmz_svc_tr"]}, loaded, prepared, "c"*64)
        self.assertIn("native_session:server-sid", groups["session"]);self.assertIn("principal:dmz_svc_tr", groups["identity"])
        self.assertEqual(groups["campaign"], ["c"*64+":identity-cohort:tr"])
        manifest["files_sha256"]["idle-journal.jsonl"] = "f"*64
        with self.assertRaisesRegex(ValueError, "pin mismatch"):prepare._groups({"case_id": "tr-05", "source_identity_group": ["qa_tr"]}, loaded, prepared, "c"*64)

    def test_failed_attempted_account_is_not_a_source_identity_group(self):
        prepared = self.root/"http";(prepared/"captures/000").mkdir(parents=True)
        raw = prepare.annotation.encoded({"session_before": {"session_id": "anonymous-sid", "principal": None},
            "session_after": {"session_id": "authenticated-sid", "principal": "emp_tr"}, "authentication": {"attempted_account": "qa_va"}})
        (prepared/"captures/000/requests.jsonl").write_bytes(raw)
        manifest = {"captures": [{"manifest_sha256": "b"*64, "prefix": "captures/000"}], "files_sha256": {"captures/000/requests.jsonl": prepare.sha(raw)}}
        assessment = SimpleNamespace(available=True, to_dict=lambda: {"principal_id": "emp_tr"})
        loaded = ([{"family_id": "actual-family"}], {}, None, manifest, SimpleNamespace(assessments_by_event={"e": assessment}))
        groups = prepare._groups({"case_id": "tr-02", "source_identity_group": ["emp_tr"]}, loaded, prepared, "c"*64)
        self.assertEqual(groups["identity"], ["principal:emp_tr"])
        self.assertIn("api_session:anonymous-sid", groups["session"]);self.assertIn("api_session:authenticated-sid", groups["session"])
        loaded[4].assessments_by_event["e"] = SimpleNamespace(available=True, to_dict=lambda: {"principal_id": "emp_te"})
        with self.assertRaisesRegex(ValueError, "crosses"):prepare._groups({"case_id": "tr-02", "source_identity_group": ["emp_tr"]}, loaded, prepared, "c"*64)

    def test_public_api_rejects_output_off_f_before_reading_control(self):
        with self.assertRaisesRegex(ValueError, "on F"):
            prepare.prepare_case("unused", "a"*64, profile="unused", profile_sha256="a"*64, output=self.root/"off-F")


if __name__ == "__main__":unittest.main()
