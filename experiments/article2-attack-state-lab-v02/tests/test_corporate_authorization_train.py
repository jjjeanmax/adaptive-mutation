"""Signed artificial API source fixtures; no measured cohort or quality claim."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import numpy as np

import corporate_train as train
import test_corporate_train as baseline


LAB = Path(__file__).resolve().parents[1]


def load_source_fixture():
    path = LAB / "deployment/corporate-services-v2/tests/test_api_v2.py"
    specification = importlib.util.spec_from_file_location("corporate_authorization_api_source_fixture", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


class CorporateAuthorizationTrainingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = load_source_fixture()
        cls.source.V2Tests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        cls.source.V2Tests.tearDownClass()

    def cohort(self, directory):
        """HTTP-only train/validation; independently signed source-only test episode."""
        root = Path(directory).resolve()
        path, _, index = baseline.fixture(root)
        case = self.source.V2Tests(methodName="runTest")
        case.setUp()
        login = case.login()
        first = case.capture_fixture(root / "source-first", receive=205.)
        case.request("/api/items", cookie=login["cookie"])
        second = case.capture_fixture(root / "source-second", receive=210.)
        input_path, _ = case.preparation(root, [first, second])
        preparation = self.source.c.strict_json(input_path.read_bytes())
        profile_path = Path(preparation["profile"])
        profile = json.loads((LAB / "config/enterprise_profile_native_collection_v1.json").read_bytes())
        profile["native_authorization_contract"] = {
            "schema_version": 1, "mode": self.source.c.authz.DUAL_USE_MODE,
            "issuer_id": case.meta["issuer_id"], "public_key_sha256": case.pin}
        # A deliberately missing observed modality proves that selective/full
        # runtime reports retain abstentions. It is not a fitted policy claim.
        profile["state_source_requirements"] = {"q" + str(q): [["endpoint"]] for q in range(6)}
        preparation["profile_sha256"] = baseline.write(profile_path, profile)
        input_pin = baseline.write(input_path, preparation)
        prepared = root / "protected-api-test"
        result = self.source.prep.prepare(input_path, input_pin, prepared)
        windows, _, _, manifest, _ = self.source.prep.load_prepared(prepared, result["manifest_sha256"])
        entry = index["entries"][-1]
        entry.update(prepared_manifest=str(prepared / "manifest.json"), prepared_manifest_sha256=result["manifest_sha256"],
                     windows=str(prepared / "windows.jsonl"), windows_sha256=result["windows_sha256"],
                     payload_artifacts=manifest["files_sha256"])
        entry["groups"]["capture"] = [first["manifest_sha256"], second["manifest_sha256"]]
        labels_path = Path(entry["labels"])
        labels = json.loads(labels_path.read_bytes())
        labels["windows_sha256"] = entry["windows_sha256"]
        labels["labels"] = [{"family_id": row["family_id"], "window_index": row["window_index"],
                             "state_label": 0 if position == 0 else None, "evidence_refs": ["unit-evidence"]}
                            for position, row in enumerate(windows)]
        entry["labels_sha256"] = baseline.write(labels_path, labels)
        return path, baseline.write(path, index), index, windows

    def fit(self, root, path, pin):
        candidate = root / "candidate"
        result = train.fit(path, pin, candidate)
        return candidate, result

    def score(self, path, pin, candidate, fitted, output, **options):
        return train.score_test(path, pin, candidate / "models.joblib", fitted["models_sha256"],
                                candidate / "training-manifest.json", fitted["training_manifest_sha256"], output, **options)

    def test_v2_dispatch_rebuilds_protected_source_and_requires_reserved_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, index, _ = self.cohort(directory)
            entry = index["entries"][-1]
            original = train._authorization_preparer
            called = []
            def loader(kind):
                module = original(kind)
                original_load = module.load_prepared
                def checked(*args, **kwargs):
                    called.append(kwargs)
                    return original_load(*args, **kwargs)
                module.load_prepared = checked
                return module
            with patch.object(train, "_authorization_preparer", side_effect=loader):
                rows, observed = train.load_observations(entry)
            self.assertEqual(len(called), 1)
            self.assertEqual(called[0]["expected_inventory"], entry["payload_artifacts"])
            self.assertEqual(called[0]["expected_windows_sha256"], entry["windows_sha256"])
            self.assertEqual(len(rows), 2);self.assertEqual(len(observed["event_ids"]), 3)
            self.assertTrue(all(e["source_context"]["identity_verified"] for row in rows for e in row["events"]))
            self.assertTrue(all("state_label" not in row for row in rows))
            missing = copy.deepcopy(entry);missing.pop("payload_artifacts")
            with self.assertRaisesRegex(ValueError, "reserved complete"):
                train.load_observations(missing)

    def test_resealed_forged_trust_window_is_refused_before_vectorization(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();path, _, index, _ = self.cohort(root)
            entry = index["entries"][-1]
            windows = [json.loads(line) for line in Path(entry["windows"]).read_bytes().splitlines()]
            windows[0]["events"][0]["source_context"]["managed_device"] = True
            Path(entry["windows"]).write_bytes(b"".join(self.source.c.encode(row) + b"\n" for row in windows))
            entry["windows_sha256"] = train.sha(Path(entry["windows"]).read_bytes())
            manifest = json.loads(Path(entry["prepared_manifest"]).read_bytes())
            manifest["files_sha256"]["windows.jsonl"] = entry["windows_sha256"]
            entry["payload_artifacts"] = manifest["files_sha256"]
            entry["prepared_manifest_sha256"] = baseline.write(Path(entry["prepared_manifest"]), manifest)
            annotations = json.loads(Path(entry["labels"]).read_bytes());annotations["windows_sha256"] = entry["windows_sha256"]
            entry["labels_sha256"] = baseline.write(Path(entry["labels"]), annotations)
            pin = baseline.write(path, index)
            candidate, fitted = self.fit(root, path, pin)
            with patch.object(train, "vectorize_records") as vectorize, self.assertRaisesRegex(ValueError, "admission or windows changed"):
                self.score(path, pin, candidate, fitted, root / "heldout", include_enterprise_gates=True)
            vectorize.assert_not_called()
            self.assertFalse((root / "heldout").exists())

    def test_fit_never_opens_any_nested_heldout_source_or_gt_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();path, pin, index, _ = self.cohort(root)
            entry = index["entries"][-1]
            heldout_root = Path(entry["prepared_manifest"]).parent
            labels = Path(entry["labels"])
            touched = []
            original = Path.open
            def guarded(path_object, *args, **kwargs):
                if path_object == labels or path_object.is_relative_to(heldout_root):
                    touched.append(str(path_object))
                    raise AssertionError("fit opened a reserved held-out source/label")
                return original(path_object, *args, **kwargs)
            with patch.object(Path, "open", guarded):
                candidate, _ = self.fit(root, path, pin)
            self.assertEqual(touched, [])
            manifest = json.loads((candidate / "training-manifest.json").read_bytes())
            self.assertFalse(manifest["test_bodies_opened"])

    def test_training_annotations_cannot_read_nested_test_source_or_digest_copy(self):
        for kind in ("nested", "digest_copy", "unlisted_under_root"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve();path, _, index, _ = self.cohort(root)
                entry = index["entries"][-1]
                name = "captures/000/requests.jsonl"
                evidence = Path(entry["prepared_manifest"]).parent / name
                digest = entry["payload_artifacts"][name]
                if kind == "digest_copy":
                    copied = root / "independent-looking-copy.jsonl";copied.write_bytes(evidence.read_bytes());evidence = copied
                elif kind == "unlisted_under_root":
                    evidence = evidence.parent / "unlisted-operator-note.txt";evidence.write_bytes(b"artificial heldout-only note")
                    digest = train.sha(evidence.read_bytes())
                training = index["entries"][0]
                annotations = json.loads(Path(training["labels"]).read_bytes())
                annotations["annotation_sources"]["unit-evidence"].update(path=str(evidence), sha256=digest)
                training["labels_sha256"] = baseline.write(Path(training["labels"]), annotations)
                pin = baseline.write(path, index)
                original = train._read
                def guarded(path_object, *args, **kwargs):
                    self.assertNotEqual(str(path_object), str(evidence), "reserved test body opened before denial")
                    return original(path_object, *args, **kwargs)
                with patch.object(train, "_read", side_effect=guarded), self.assertRaisesRegex(ValueError, "reserved cohort/test"):
                    self.fit(root, path, pin)

    def test_full_gate_files_precede_truth_join_and_keep_q0_abstention_support(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();path, pin, _, _ = self.cohort(root)
            candidate, fitted = self.fit(root, path, pin)
            output = root / "heldout"
            original = train.load_labels
            joined = []
            def after_predictions(entry, *args, **kwargs):
                if entry["partition"] == "test":
                    self.assertTrue((output / "predictions-before-label-join.json").is_file())
                    gated = output / "full-gate-predictions-before-label-join.json"
                    self.assertTrue(gated.is_file())
                    self.assertNotIn("state_label", gated.read_text())
                    joined.append(entry["capture_id"])
                return original(entry, *args, **kwargs)
            with patch.object(train, "load_labels", side_effect=after_predictions):
                self.score(path, pin, candidate, fitted, output, include_enterprise_gates=True)
            self.assertEqual(joined, ["test-unit-capture"])
            report = json.loads((output / "report.json").read_bytes())
            self.assertTrue(report["enterprise_evidence_gates_applied"])
            self.assertEqual((report["known_truth_windows"], report["unknown_truth_windows"]), (1, 1))
            self.assertIn("not live", report["gate_timing"])
            for metrics in report["metrics"].values():
                gate = metrics["full_enterprise_evidence_decisions"]
                matrix = np.asarray(gate["state"]["confusion_matrix"])
                self.assertEqual(matrix.shape, (6, 7));self.assertEqual(matrix[0, 6], 1)
                self.assertEqual(gate["abstained"], 1);self.assertEqual(gate["accepted"], 0)
                self.assertEqual([x["support"] for x in gate["state"]["per_state"]], [1, 0, 0, 0, 0, 0])
                self.assertEqual(gate["binary"]["attack_support"], 0)
                self.assertIsNone(gate["binary"]["recall"])

    def test_full_gate_option_cannot_upgrade_old_http_rows_to_admitted_v2(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();path, pin, _ = baseline.fixture(root)
            candidate, fitted = self.fit(root, path, pin)
            output = root / "heldout"
            with patch.object(train, "load_labels") as join, self.assertRaisesRegex(ValueError, "reserved complete V2"):
                self.score(path, pin, candidate, fitted, output, include_enterprise_gates=True)
            join.assert_not_called();self.assertFalse(output.exists())


if __name__ == "__main__":unittest.main()
