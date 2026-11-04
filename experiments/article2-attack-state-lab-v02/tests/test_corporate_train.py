"""Pure temporary-file fixtures, never measured corporate data or a benchmark."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import joblib
import numpy as np

import corporate_train as train
from evaluator_runtime import evaluate_windows, load_bundle


def write(path, value):
    raw = (json.dumps(value, allow_nan=True) + "\n").encode()
    path.write_bytes(raw)
    return train.sha(raw)


def fixture(root, *, normal_only=False):
    root = Path(root).resolve()
    entries = []
    for part, labels in (("train", [0]*5+[1, 2, 3, 4, 5]*2),
                         ("validation", [0, 0, 1, 2, 3, 4, 5, None]),
                         ("test", [0, 1, 2, 3, 4, 5, None])):
        folder = root/part;folder.mkdir()
        rows = [{"family_id": part+"-observed-session", "window_index": index,
                 "clock_domain": "run_relative", "window_seconds": 1.,
                 "window_start_s": float(index), "window_end_s": float(index+1),
                 "events": [{"event_id": part+"-observation-"+str(index), "source": "http",
                    "occurred_s": index+.1, "received_s": index+.2,
                    "operation": "http_request", "result": "success", "status": 200,
                    "route": "/api/items", "target": "unit-service-"+str(index % 3)}]}
                for index in range(len(labels))]
        windows = folder/"windows.jsonl"
        windows.write_bytes(b"".join((json.dumps(row)+"\n").encode() for row in rows))
        windows_sha = train.sha(windows.read_bytes())
        capture = train.sha((part+"-unit-capture").encode())
        manifest = {"schema_version": 1, "kind": "measured_polling_first_receipts_not_continuous_sensor_delivery",
                    "ground_truth_used": False, "model_fitted": False, "first_receipt_preserved": True,
                    "future_identity_enrichment_used": False, "window_count": len(rows), "event_count": len(rows),
                    "run_start_epoch": 100., "window_seconds": 1., "captures": [{"manifest_sha256": capture}],
                    "files_sha256": {"windows.jsonl": windows_sha}}
        evidence = folder/"operator-unit-fixture.txt"
        evidence.write_bytes(b"Artificial unit fixture only; not a real operator/corporate run.\n")
        annotations = {"schema_version": 1, "kind": "independent_window_state_labels", "windows_sha256": windows_sha,
                       "annotation_sources": {"unit-evidence": {"kind": "operator_action_result", "path": str(evidence), "sha256": train.sha(evidence.read_bytes())}},
                       "labels": [{"family_id": row["family_id"], "window_index": row["window_index"],
                         "state_label": 0 if normal_only else state, "evidence_refs": ["unit-evidence"]}
                                  for row, state in zip(rows, labels)]}
        entry = {"capture_id": part+"-unit-capture", "partition": part,
                 "prepared_manifest": str(folder/"manifest.json"), "prepared_manifest_sha256": write(folder/"manifest.json", manifest),
                 "windows": str(windows), "windows_sha256": windows_sha,
                 "labels": str(folder/"labels.json"), "labels_sha256": write(folder/"labels.json", annotations),
                 "groups": {"capture": [capture], "session": [part+"-session-group"],
                            "identity": [part+"-identity-group"], "campaign": [part+"-campaign-group"]}}
        entries.append(entry)
    index = {"schema_version": 1, "kind": "measured_corporate_state_cohort",
             "annotation_authority": "independent_operator_and_protected_audit", "state_definitions": "lab02-q0-q5-v09",
             "decision_policy": {"max_validation_fpr": .05, "max_selective_risk": .1, "min_coverage": .7, "min_sources": 1},
             "entries": entries}
    path = root/"cohort.json"
    return path, write(path, index), index


def mutate_windows(entry, change):
    path = Path(entry["windows"])
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    change(rows)
    path.write_bytes(b"".join((json.dumps(row, allow_nan=True)+"\n").encode() for row in rows))
    entry["windows_sha256"] = train.sha(path.read_bytes())
    manifest = json.loads(Path(entry["prepared_manifest"]).read_bytes())
    manifest["files_sha256"]["windows.jsonl"] = entry["windows_sha256"]
    entry["prepared_manifest_sha256"] = write(Path(entry["prepared_manifest"]), manifest)


class CorporateTrainingTests(unittest.TestCase):
    def test_fitting_and_calibration_receive_only_their_allowed_partitions(self):
        with tempfile.TemporaryDirectory() as directory:
            path, pin, _ = fixture(directory)
            original_fit, original_threshold = train.fit_state, train.choose_threshold
            original_uncertainty = train.calibrate_uncertainty
            def fit_train(rows, cols):
                self.assertTrue(all(row["family_id"].startswith("train-") for row, _ in rows))
                return original_fit(rows, cols)
            def threshold_validation(rows, *args, **kwargs):
                self.assertTrue(all(row["family_id"].startswith("validation-") for row, _ in rows))
                self.assertEqual(len(rows), 7)
                return original_threshold(rows, *args, **kwargs)
            def uncertainty_validation(probabilities, labels, masks, **kwargs):
                self.assertEqual(labels.tolist(), [0, 0, 1, 2, 3, 4, 5])
                return original_uncertainty(probabilities, labels, masks, **kwargs)
            with patch.object(train, "fit_state", side_effect=fit_train) as fitting, patch.object(train, "choose_threshold", side_effect=threshold_validation) as threshold, patch.object(train, "calibrate_uncertainty", side_effect=uncertainty_validation) as uncertainty:
                train.fit(path, pin, Path(directory)/"candidate")
            self.assertEqual((fitting.call_count, threshold.call_count, uncertainty.call_count), (3, 3, 3))

    def test_fit_never_opens_test_bodies_and_exports_six_state_only_models(self):
        with tempfile.TemporaryDirectory() as directory:
            path, pin, index = fixture(directory)
            heldout = index["entries"][-1]
            # Even unavailable test files must not affect fitting; metadata pins
            # reserve them for a later score command.
            for name in ("windows", "labels", "prepared_manifest"):Path(heldout[name]).unlink()
            original = train._read
            def guarded(p, *args, **kwargs):
                self.assertNotIn(str(p), [heldout[k] for k in ("windows", "labels", "prepared_manifest")])
                return original(p, *args, **kwargs)
            out = Path(directory)/"candidate"
            with patch.object(train, "_read", side_effect=guarded):result = train.fit(path, pin, out)
            bundle = joblib.load(out/"models.joblib")
            self.assertEqual(bundle["behavior_claims"], train.BEHAVIOR_UNAVAILABLE)
            self.assertIsNone(bundle["technique_classifier"])
            self.assertEqual(set(bundle["state_models"]), {"P1", "P2", "P3"})
            self.assertEqual(bundle["feature_schema_id"], train.CORPORATE_FEATURE_SCHEMA_ID)
            self.assertEqual(tuple(bundle["anomaly_model"].feature_names), train.CORPORATE_P2_BASE)
            self.assertEqual(bundle["feature_sets"], train.CORPORATE_FEATURE_SETS)
            self.assertEqual(result["status"], "state_only_candidate_fitted_not_tested_or_deployed")
            manifest = json.loads((out/"training-manifest.json").read_bytes())
            self.assertFalse(manifest["test_bodies_opened"])
            self.assertFalse(manifest["test_evaluated"])
            self.assertEqual(manifest["partitions"]["validation"]["unknown_state_windows"], 1)
            self.assertEqual(bundle["anomaly_model"].n_fit_, 5)
            for model in bundle["state_models"].values():self.assertEqual(list(model.model[-1].classes_), list(range(6)))
            self.assertNotIn("unit-evidence", str(bundle))
            loaded = load_bundle(out/"models.joblib")
            observed, _ = train.load_observations(index["entries"][0])
            native_profile = json.loads((Path(__file__).parents[1]/"config/enterprise_profile_r07.json").read_text(encoding="utf-8"))
            for tier in ("P1", "P2", "P3"):
                runtime = evaluate_windows(copy.deepcopy(observed), loaded, variant=tier, enterprise_profile=native_profile)
                self.assertEqual(runtime["behavior_claims"], train.BEHAVIOR_UNAVAILABLE)
                for row in runtime["results"]:
                    self.assertEqual(len(row["state_distribution"]), 6)
                    self.assertEqual(row["detected_behaviors"], [])
                    self.assertEqual(row["detected_behaviors_status"], train.BEHAVIOR_UNAVAILABLE)

    def test_separate_holdout_pins_and_predictions_precede_label_join(self):
        with tempfile.TemporaryDirectory() as directory:
            path, pin, index = fixture(directory);out = Path(directory)/"candidate"
            fitted = train.fit(path, pin, out);scored = Path(directory)/"heldout"
            original = train.load_labels
            def after_predictions(entry, *args, **kwargs):
                if entry["partition"] == "test":self.assertTrue((scored/"predictions-before-label-join.json").is_file())
                return original(entry, *args, **kwargs)
            with patch.object(train, "load_labels", side_effect=after_predictions):
                result = train.score_test(path, pin, out/"models.joblib", fitted["models_sha256"],
                    out/"training-manifest.json", fitted["training_manifest_sha256"], scored)
            self.assertEqual(result["unknown_truth_windows"], 1)
            report = json.loads((scored/"report.json").read_bytes())
            self.assertFalse(report["enterprise_evidence_gates_applied"])
            self.assertEqual(report["known_truth_windows"], 6)
            self.assertEqual(report["behavior_claims"], train.BEHAVIOR_UNAVAILABLE)
            for model in report["metrics"].values():self.assertEqual(np.asarray(model["decisions_before_enterprise_evidence_gates"]["state"]["confusion_matrix"]).shape, (6, 7))

    def test_group_union_rejects_every_metadata_leak_before_data_reads(self):
        for kind in train.GROUPS:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                path, _, index = fixture(directory)
                index["entries"][2]["groups"][kind].append(index["entries"][0]["groups"][kind][0])
                pin = write(path, index)
                with patch.object(train, "load_observations") as load, self.assertRaisesRegex(ValueError, "split leakage"):
                    train.fit(path, pin, Path(directory)/"candidate")
                load.assert_not_called()

    def test_missing_six_states_refuses_normal_only_cohort_without_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path, pin, _ = fixture(directory, normal_only=True);out = Path(directory)/"candidate"
            with self.assertRaisesRegex(ValueError, "missing states"):
                train.fit(path, pin, out)
            self.assertFalse(out.exists())

    def test_nested_truth_and_retimed_or_invalid_observations_refuse(self):
        changes = [lambda rows: rows[0]["events"][0].update(state_label=4),
                   lambda rows: rows[0]["events"][0].update(extra={"campaign_id": "secret"}),
                   lambda rows: rows[0]["events"][0].update(received_s=3.),
                   lambda rows: rows[0]["events"][0].update(received_s=True),
                   lambda rows: rows[0]["events"][0].update(source="invalid-source")]
        for change in changes:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                _, _, index = fixture(directory);entry = index["entries"][0]
                mutate_windows(entry, change)
                with self.assertRaises(ValueError):train.load_observations(entry)

    def test_truth_only_join_cannot_change_feature_vectors(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, index = fixture(directory);entry = index["entries"][0]
            observations, _ = train.load_observations(entry)
            rows = train.vectorize_records(observations)
            before = train.X(rows, train.P3).copy()
            truth = train.load_labels(entry, observations)
            changed = {key: (value+1) % 6 for key, value in truth.items()}
            self.assertFalse(np.array_equal([r["state_label"] for r, _ in train._labeled(rows, truth)], [r["state_label"] for r, _ in train._labeled(rows, changed)]))
            np.testing.assert_array_equal(before, train.X(train._labeled(rows, changed), train.P3))
            self.assertTrue(all("state_label" not in row for row in observations))

    def test_tamper_unknown_labels_and_missing_protected_evidence_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            path, pin, index = fixture(directory);entry = index["entries"][0]
            Path(entry["windows"]).write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "checksum"):train.fit(path, pin, Path(directory)/"candidate")
        with tempfile.TemporaryDirectory() as directory:
            _, _, index = fixture(directory);entry = index["entries"][0];rows, _ = train.load_observations(entry)
            labels = json.loads(Path(entry["labels"]).read_bytes())
            labels["labels"][0]["state_label"] = False
            entry["labels_sha256"] = write(Path(entry["labels"]), labels)
            with self.assertRaisesRegex(ValueError, "state must"):train.load_labels(entry, rows)
            labels["labels"][0]["state_label"] = None
            labels["annotation_sources"]["unit-evidence"]["kind"] = "model_prediction"
            entry["labels_sha256"] = write(Path(entry["labels"]), labels)
            with self.assertRaisesRegex(ValueError, "independent"):train.load_labels(entry, rows)

    def test_fake_independent_index_cannot_hide_observed_test_overlap(self):
        with tempfile.TemporaryDirectory() as directory:
            path, _, index = fixture(directory)
            target = index["entries"][-1]
            mutate_windows(target, lambda rows: rows[0]["events"][0].update(event_id="train-observation-0"))
            labels = json.loads(Path(target["labels"]).read_bytes());labels["windows_sha256"] = target["windows_sha256"]
            target["labels_sha256"] = write(Path(target["labels"]), labels)
            pin = write(path, index);out = Path(directory)/"candidate";fitted = train.fit(path, pin, out)
            with self.assertRaisesRegex(ValueError, "test overlaps"):
                train.score_test(path, pin, out/"models.joblib", fitted["models_sha256"], out/"training-manifest.json", fitted["training_manifest_sha256"], Path(directory)/"heldout")

    def test_legacy_batch_or_missing_capture_group_cannot_claim_first_receipt(self):
        for change in (lambda m: m.update(kind="measured_batch_windows_not_online_benchmark"),
                       lambda m: m.update(first_receipt_preserved=False),
                       lambda m: m["captures"][0].update(manifest_sha256="f"*64)):
            with tempfile.TemporaryDirectory() as directory:
                _, _, index = fixture(directory);entry = index["entries"][0]
                manifest = json.loads(Path(entry["prepared_manifest"]).read_bytes());change(manifest)
                entry["prepared_manifest_sha256"] = write(Path(entry["prepared_manifest"]), manifest)
                with self.assertRaises(ValueError):train.load_observations(entry)

    def test_unknowns_do_not_create_transitions_or_initial_q0(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, index = fixture(directory);entry = index["entries"][-1]
            observations, _ = train.load_observations(entry);features = train.vectorize_records(observations)
            truth = {_key: None for _key in map(train._key, observations)}
            transition, prior, skipped = train._sequence_fit(features, truth)
            np.testing.assert_allclose(transition, np.full((6, 6), 1/6))
            np.testing.assert_allclose(prior, np.full(6, 1/6))
            self.assertEqual(skipped, len(observations)-1)

    def test_test_label_checksum_is_verified_before_model_prediction_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path, pin, index = fixture(directory);out = Path(directory)/"candidate"
            fitted = train.fit(path, pin, out)
            original_bytes = (out/"models.joblib").read_bytes()
            with self.assertRaisesRegex(ValueError, "new absolute"):
                train.fit(path, pin, out)
            self.assertEqual((out/"models.joblib").read_bytes(), original_bytes)
            Path(index["entries"][-1]["labels"]).write_bytes(b"modified test GT")
            with patch.object(train.joblib, "load") as load, self.assertRaisesRegex(ValueError, "checksum"):
                train.score_test(path, pin, out/"models.joblib", fitted["models_sha256"], out/"training-manifest.json", fitted["training_manifest_sha256"], Path(directory)/"heldout")
            load.assert_not_called()
            self.assertFalse((Path(directory)/"heldout").exists())

    def test_annotation_evidence_cannot_open_any_reserved_test_body_or_digest_copy(self):
        for field in ("prepared_manifest", "windows", "labels", "copied_labels", "unlisted_payload"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                path, _, index = fixture(directory)
                training, heldout = index["entries"][0], index["entries"][-1]
                actual = "labels" if field in {"copied_labels", "unlisted_payload"} else field
                bad_path = heldout[actual]
                bad_sha = heldout[actual+"_sha256"]
                if field == "copied_labels":
                    alias = Path(directory)/"copied-heldout-body.json"
                    alias.write_bytes(Path(bad_path).read_bytes());bad_path = str(alias)
                if field == "unlisted_payload":
                    extra = Path(heldout["windows"]).parent/"events.jsonl"
                    extra.write_bytes(b"Held-out raw payload must not be opened during fit.\n")
                    bad_path, bad_sha = str(extra), train.sha(extra.read_bytes())
                labels = json.loads(Path(training["labels"]).read_bytes())
                labels["annotation_sources"]["unit-evidence"].update(path=bad_path, sha256=bad_sha)
                training["labels_sha256"] = write(Path(training["labels"]), labels)
                pin = write(path, index)
                reserved = {heldout[k] for k in ("prepared_manifest", "windows", "labels")}|{bad_path}
                original = train._read
                def tracked(p, *args, **kwargs):
                    self.assertNotIn(str(p), reserved, "fit opened reserved held-out annotation evidence")
                    return original(p, *args, **kwargs)
                with patch.object(train, "_read", side_effect=tracked), self.assertRaisesRegex(ValueError, "reserved cohort/test"):
                    train.fit(path, pin, Path(directory)/"candidate")

    def test_http_polling_export_cannot_spoof_native_support_or_a_new_input_kind(self):
        changes = [lambda rows: rows[0]["events"][0].update(source="endpoint", operation="discovery_action"),
                   lambda rows: rows[0]["events"][0].update(source="auth", operation="remote_session_open"),
                   lambda rows: rows[0].update(native_observations=[{"claimed": "proof"}])]
        for change in changes:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                _, _, index = fixture(directory);entry = index["entries"][0]
                mutate_windows(entry, change)
                with self.assertRaisesRegex(ValueError, "polling kind"):
                    train.load_observations(entry)


if __name__ == "__main__":unittest.main()
