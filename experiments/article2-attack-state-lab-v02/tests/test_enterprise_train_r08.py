"""R08 fitting boundaries and counting invariants; software fixtures only.

Artificial feature/label rows below exercise orchestration, not enterprise
quality. They are isolated in temporary directories and supply no experiment
results or deployment candidate. Protected source admission has separate
signed-input tests; this file tests its consumer's irreversible stage order.
"""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import joblib

import enterprise_train_r08 as train
import enterprise_inputs_r08 as inputs
import test_enterprise_cohort_r08 as cohort_fixture
import test_enterprise_inputs_r08 as source_fixture


def _pin(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _entry(name):
    return {"capture_id": name, "prepared_manifest_sha256": _pin(name+"manifest"),
            "windows_sha256": _pin(name+"windows"),
            "groups": {kind: [name+":"+kind] for kind in ("capture", "session", "identity", "campaign")}}


def _decision(state=None, *, attack=False):
    return {"decision": "abstain" if state is None else "accepted",
            "predicted_state": state, "attack_detected": attack}


class EnterpriseTrainR08Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source_fixture.EnterpriseInputTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        source_fixture.EnterpriseInputTests.tearDownClass()

    def actual_batch(self, root):
        fixture = source_fixture.EnterpriseInputTests(methodName="runTest")
        rows, profile, native, authorization = fixture.loaded(root)
        return inputs.admit_inputs(rows, profile, authorization, native)

    @staticmethod
    def part(batch, *, label=None):
        return {"partition": "train", "admitted": [batch], "entries": [_entry("train-fixture")],
                "truth": {(row["family_id"], row["window_index"]): label for row in batch.records},
                "provenance": {"kind": "software_fixture_only", "test_partition_opened": False}}

    def test_transitive_dependence_counts_components_and_is_order_invariant(self):
        entries = [_entry(name) for name in ("a", "b", "c", "d")]
        entries[1]["groups"]["identity"] = entries[0]["groups"]["identity"]
        entries[2]["groups"]["campaign"] = entries[1]["groups"]["campaign"]
        groups = train._groups(entries)
        self.assertEqual(groups[0], groups[1])
        self.assertEqual(groups[1], groups[2])
        self.assertNotEqual(groups[2], groups[3])
        expected = dict(zip((entry["capture_id"] for entry in entries), groups))
        reversed_entries = list(reversed(entries))
        self.assertEqual(expected, dict(zip((entry["capture_id"] for entry in reversed_entries),
                                           train._groups(reversed_entries))))
        # Equal independently reserved bytes are dependent even if the caller
        # supplies different acquisition IDs and friendly group names.
        entries[3]["windows_sha256"] = entries[0]["windows_sha256"]
        self.assertEqual(len(set(train._groups(entries))), 1)

    def test_prepared_assembles_features_without_reading_truth_and_keeps_unavailable_rows(self):
        class NoTruthRead:
            def __getitem__(self, key):
                raise AssertionError("truth joined before feature assembly")
        original = [
            {"family_id": "observed-family", "window_index": 0, "features": {"value": 1.}},
            {"family_id": "observed-family", "window_index": 1, "features": None},
        ]
        part = {"entries": [_entry("a")], "admitted": [object()], "truth": NoTruthRead()}
        with patch.object(train, "prepare_features", return_value=copy.deepcopy(original)) as prepare:
            result = train._prepared(part)
        self.assertEqual(prepare.call_count, 1)
        self.assertEqual(len(result), 2)
        self.assertIsNone(result[1]["features"])
        self.assertEqual(result[0]["independent_group"], result[1]["independent_group"])
        self.assertNotEqual(result[0]["sample_id"], result[1]["sample_id"])
        self.assertEqual(result[0]["session_id"], result[1]["session_id"])
        self.assertNotIn("state_label", result[0])

    def test_score_stage_retains_none_distribution_and_does_not_read_policy_truth(self):
        class NoTruthRead:
            def __getitem__(self, key):
                raise AssertionError("truth accessed inside label-free scoring")
        entries = [_entry("a"), _entry("b")]
        part = {"entries": entries, "admitted": ["admitted-a", "admitted-b"], "truth": NoTruthRead()}
        results = [{"family_id": "a", "window_index": 0, "final_uncalibrated_distribution": None},
                   {"family_id": "b", "window_index": 1, "final_uncalibrated_distribution": [.2]*5+[0.]}]
        with patch.object(train, "score_candidate", side_effect=[{"results": [row]} for row in results]) as score:
            actual = train._scores(part, object(), train.VARIANTS[0])
        self.assertEqual(len(actual), 2)
        self.assertIsNone(actual[0]["final_uncalibrated_distribution"])
        self.assertNotEqual(actual[0]["independent_group"], actual[1]["independent_group"])
        self.assertTrue(all(call.kwargs["coverage_admission"] is None for call in score.call_args_list))

    def test_insufficient_normal_train_writes_refusal_and_never_fits_substitute_or_opens_test(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = root/"signed-source";data.mkdir()
            batch = self.actual_batch(data)
            index_root = root/"metadata";index_root.mkdir()
            path, pin, index = cohort_fixture.fixture(index_root)
            # The held-out artifacts are deliberately absent. Index auditing is
            # metadata-only; a source body open here would be an ordering bug.
            for entry in index["entries"][1:]:
                Path(entry["labels"]).unlink()
                for proof in entry["annotation_proofs"]:
                    Path(proof["path"]).unlink()
            part = self.part(batch, label=0)
            def only_train(index, name, **kwargs):
                self.assertEqual(name, "train")
                self.assertTrue(kwargs.get("for_fit"))
                return part
            output = root/"refused-fit"
            with patch.object(train, "load_partition", side_effect=only_train), \
                    patch.object(train, "SupervisedStateEstimator") as classifier, \
                    patch.object(train.joblib, "dump") as dump:
                report = train.fit(path, pin, output)
            classifier.assert_not_called();dump.assert_not_called()
            self.assertEqual(report["status"], "refused_insufficient_train_support")
            self.assertEqual(report["reason"], "normal_profile_or_six_state_train_support_unavailable")
            self.assertFalse(report["test_bodies_opened"])
            self.assertEqual(report["train_observed_windows"], len(batch.records))
            self.assertTrue(report["all_windows_retained"])
            self.assertFalse((output/"models.joblib").exists())
            baseline = json.loads((output/"normal-baseline.json").read_bytes())
            self.assertTrue(all(not profile["eligible"] for profile in baseline["profiles"]))
            self.assertTrue((output/"training-manifest.json").is_file())

    def test_no_train_features_preserves_refusal_manifest_without_accessing_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metadata = root/"metadata";metadata.mkdir()
            path, pin, _ = cohort_fixture.fixture(metadata)
            part = {"entries": [_entry("a")], "admitted": [object()],
                    "provenance": {"kind": "software_fixture_only"}}
            class NoTruthRead:
                def __getitem__(self, key):raise AssertionError("unavailable features need no labels")
            part["truth"] = NoTruthRead()
            empty = [{"family_id": "observed", "window_index": 0, "features": None}]
            output = root/"no-features"
            with patch.object(train, "load_partition", return_value=part), \
                    patch.object(train, "prepare_features", return_value=empty), \
                    patch.object(train, "ContextualBaselineModel") as baseline, \
                    patch.object(train.joblib, "dump") as dump:
                report = train.fit(path, pin, output)
            baseline.assert_not_called();dump.assert_not_called()
            self.assertEqual(report["reason"], "no_admitted_train_feature_rows")
            self.assertEqual(report["train_feature_unavailable_windows"], 1)
            self.assertEqual({item.name for item in output.iterdir()}, {"training-manifest.json"})

    def test_chronological_index_failure_happens_before_partition_or_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, _, value = cohort_fixture.fixture(root)
            value["entries"][1]["declared_interval"]["start_epoch"] = 109.
            pin = cohort_fixture.write(path, value)
            with patch.object(train, "load_partition", side_effect=AssertionError("partition opened")) as loader:
                with self.assertRaisesRegex(ValueError, "chronology"):
                    train.fit(path, pin, root/"refused")
            loader.assert_not_called()
            self.assertFalse((root/"refused").exists())

    def test_fitting_accounts_for_calibration_policy_shortage_and_never_opens_test(self):
        # These deliberately artificial features test the real baseline,
        # classifier, calibration-refusal and model serializer composition.
        # Native source and calibrated corporate quality are not inferred.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metadata = root/"metadata";metadata.mkdir()
            path, pin, _ = cohort_fixture.fixture(metadata)
            prepared, truth = [], {}
            labels = [0]*30+[q for q in range(1, 6) for _ in range(2)]+[None]
            for i, label in enumerate(labels):
                row = {"family_id": "fixture-family-"+str(i), "window_index": 0,
                       "clock_domain": "run_relative", "run_start_epoch": 100.,
                       "model_asof_s": 1., "decision_time_s": 1., "coverage": "unobserved",
                       "features": {name: float((label or 0)+i%3/10) for name in train.RAW_FEATURE_NAMES},
                       "context": {"service_class": "application", "principal_role": "staff", "interaction_class": "request"},
                       "sample_id": "fixture-sample-"+str(i), "session_id": "fixture-session-"+str(i),
                       "capture_id": "fixture-capture-"+str(i%3), "independent_group": "train-component-"+str(i%3)}
                prepared.append(row);truth[train._key(row)] = label
            parts = {"train": {"truth": truth, "provenance": {"kind": "software_fixture_only"}}}
            for part_name in ("calibration", "policy"):
                parts[part_name] = {"partition": part_name, "truth": {
                    (part_name+"-family-"+str(i), 0): q for i, q in enumerate(list(range(6))+[None])},
                    "provenance": {"kind": "software_fixture_only", "partition": part_name}}
            calls = []
            def partition(index, name, **kwargs):
                calls.append(name)
                self.assertTrue(kwargs.get("for_fit"))
                self.assertNotEqual(name, "test")
                return parts[name]
            def scores(part, bundle, variant):
                result = []
                for i, ((family, index), label) in enumerate(part["truth"].items()):
                    value = None
                    if variant == train.VARIANTS[0] and label is not None and label != 2:
                        value = [.002]*6;value[label] = .99
                    result.append({"family_id": family, "window_index": index,
                                   "final_uncalibrated_distribution": value,
                                   "model_applicable": value is not None,
                                   "independent_group": part["partition"]+"-component-"+str(i)})
                return result
            output = root/"fit-software-fixture"
            with patch.object(train, "load_partition", side_effect=partition), \
                    patch.object(train, "_prepared", return_value=prepared), \
                    patch.object(train, "_scores", side_effect=scores):
                report = train.fit(path, pin, output)
            self.assertEqual(calls, ["train", "calibration", "policy"])
            self.assertFalse(report["test_bodies_opened"])
            self.assertEqual(report["variants"][train.VARIANTS[0]]["calibration_observed_windows"], 7)
            self.assertEqual(report["variants"][train.VARIANTS[0]]["calibration_score_and_truth_available"], 5)
            self.assertEqual(report["variants"][train.VARIANTS[0]]["policy_known_truth_windows"], 6)
            first = report["variants"][train.VARIANTS[0]]
            self.assertEqual(first["calibration"]["status"], "insufficient_support")
            self.assertIsNone(first["calibration"]["temperature"])
            self.assertEqual(first["policy"]["status"], "uncalibrated")
            self.assertEqual(first["policy"]["support"]["samples"], 6)
            self.assertEqual(first["policy"]["applicability"]["unavailable_probability_count"], 6)
            second = report["variants"][train.VARIANTS[1]]
            self.assertIsNone(second["calibration"]);self.assertIsNone(second["policy"])
            self.assertTrue(all(item["status"] == "unavailable_or_unselected" for item in report["variants"].values()))
            bundle = joblib.load(output/"models.joblib")
            self.assertEqual(bundle["baseline"]["fit_metadata"]["normal_windows"], 30)
            self.assertEqual(bundle["baseline"]["fit_metadata"]["excluded_unlabeled_windows"], 1)
            self.assertEqual(bundle["baseline"]["fit_metadata"]["excluded_labeled_non_normal_windows"], 10)
            self.assertEqual(bundle["temporal"]["status"], "refused_insufficient_train_support")
            self.assertIsNone(bundle["temporal"]["Q"])
            self.assertEqual(report["models_sha256"], hashlib.sha256((output/"models.joblib").read_bytes()).hexdigest())

    def test_unknown_truth_is_separate_and_known_abstentions_remain_false_negatives(self):
        truth_values = [0, 0, 0, 1, 3, 4, None, None]
        decisions = [_decision(0), _decision(), _decision(3, attack=True), _decision(),
                     _decision(3, attack=True), _decision(3, attack=True), _decision(5, attack=True), _decision()]
        predictions = [{"family_id": "fixture", "window_index": i, "decision": value}
                       for i, value in enumerate(decisions)]
        truth = {("fixture", i): value for i, value in enumerate(truth_values)}
        actual = train.decision_metrics(predictions, truth)
        self.assertEqual(actual["observed_windows"], 8)
        self.assertEqual(actual["known_truth_windows"], 6)
        self.assertEqual(actual["unknown_truth_windows"], 2)
        self.assertEqual(actual["accepted_known_truth"], 4)
        self.assertEqual(actual["coverage_all_observed"], 5/8)
        self.assertEqual(actual["coverage_known_truth"], 4/6)
        self.assertEqual(actual["accepted_accuracy_known_truth"], 2/4)
        self.assertEqual(actual["correct_fraction_all_known_truth"], 2/6)
        self.assertEqual({key: actual["binary"][key] for key in ("tp", "fn", "fp", "tn")},
                         {"tp": 2, "fn": 1, "fp": 1, "tn": 2})
        self.assertEqual(actual["binary"]["recall"], 2/3)
        self.assertEqual(actual["binary"]["fpr"], 1/3)
        self.assertEqual(actual["state_confusion_matrix_6x7"][1][6], 1)
        self.assertEqual(actual["state_confusion_matrix_6x7"][0][6], 1)
        self.assertEqual(sum(map(sum, actual["state_confusion_matrix_6x7"])), 6)
        self.assertEqual(actual["operational_metrics"]["status"], "not_computed")

    def test_empty_or_all_unknown_truth_never_invents_accuracy_fpr_or_recall(self):
        for predictions, truth in (([], {}), ([{"family_id": "unknown", "window_index": 0,
                                             "decision": _decision(3, attack=True)}], {("unknown", 0): None})):
            actual = train.decision_metrics(predictions, truth)
            for field in ("accepted_accuracy_known_truth", "correct_fraction_all_known_truth", "macro_f1_abstention_as_miss"):
                self.assertIsNone(actual[field])
            self.assertIsNone(actual["binary"]["fpr"])
            self.assertIsNone(actual["binary"]["recall"])
            self.assertEqual(sum(map(sum, actual["state_confusion_matrix_6x7"])), 0)

    def test_test_predictions_are_persisted_before_first_label_open(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metadata = root/"metadata";metadata.mkdir()
            index_path, index_pin, _ = cohort_fixture.fixture(metadata)
            model = root/"models.joblib";model.write_bytes(b"opaque software loader fixture")
            model_pin = hashlib.sha256(model.read_bytes()).hexdigest()
            source_pins = {"fixture.py": _pin("frozen software fixture")}
            manifest = {"kind": "enterprise_r08_training_manifest", "test_bodies_opened": False,
                        "cohort_index_sha256": index_pin, "models_sha256": model_pin,
                        "protocol_sha256": inputs.PROTOCOL_SHA256, "source_sha256_utf8_lf": source_pins}
            manifest_path = root/"training-manifest.json"
            manifest_pin = cohort_fixture.write(manifest_path, manifest)
            output = root/"heldout-replay"
            order, saved = [], {}
            predictions = [{"family_id": "heldout", "window_index": 0, "decision": _decision()},
                           {"family_id": "heldout", "window_index": 1, "decision": _decision()}]
            def partition(index, name, *, labels=True, **kwargs):
                self.assertEqual(name, "test")
                if not labels:
                    order.append("unlabeled")
                    self.assertFalse(output.exists())
                    return {"admitted": ["protected-test-batch"], "entries": [_entry("test")], "truth": None}
                order.append("labels")
                target = output/"predictions-before-labels.json"
                self.assertTrue(target.is_file())
                saved["bytes"] = target.read_bytes()
                document = json.loads(saved["bytes"])
                self.assertEqual(set(document), set(train.VARIANTS))
                self.assertTrue(all(len(rows) == 2 for rows in document.values()))
                return {"truth": {("heldout", 0): 3, ("heldout", 1): None},
                        "provenance": {"kind": "software_fixture_only"}}
            def evaluate(batch, bundle, *, variant, **kwargs):
                self.assertEqual(order[0], "unlabeled")
                self.assertNotIn("labels", order)
                order.append(variant)
                return {"results": copy.deepcopy(predictions)}
            with patch.object(train, "_source_pins", return_value=source_pins), \
                    patch.object(train.joblib, "load", return_value=object()), \
                    patch.object(train, "validate_bundle"), \
                    patch.object(train, "load_partition", side_effect=partition), \
                    patch.object(train, "evaluate_batch", side_effect=evaluate):
                report = train.score_test(index_path, index_pin, model, model_pin,
                                          manifest_path, manifest_pin, output)
            self.assertEqual(order, ["unlabeled", *train.VARIANTS, "labels"])
            self.assertEqual(report["predictions_before_labels_sha256"], hashlib.sha256(saved["bytes"]).hexdigest())
            self.assertTrue(report["predictions_written_before_test_labels_opened"])
            for metrics in report["variants"].values():
                self.assertEqual(metrics["unknown_truth_windows"], 1)
                self.assertEqual(metrics["binary"]["fn"], 1)
                self.assertEqual(metrics["coverage_known_truth"], 0)

    def test_unfrozen_manifest_refuses_before_any_test_partition_open(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metadata = root/"metadata";metadata.mkdir()
            path, pin, _ = cohort_fixture.fixture(metadata)
            source_pins = {"fixture.py": _pin("frozen software fixture")}
            value = {"kind": "enterprise_r08_training_manifest", "test_bodies_opened": False,
                     "cohort_index_sha256": pin, "models_sha256": _pin("model"),
                     "protocol_sha256": inputs.PROTOCOL_SHA256,
                     "source_sha256_utf8_lf": {"fixture.py": _pin("changed source")}}
            manifest_path = root/"training-manifest.json"
            manifest_pin = cohort_fixture.write(manifest_path, value)
            with patch.object(train, "_source_pins", return_value=source_pins), \
                    patch.object(train, "load_partition", side_effect=AssertionError("TEST opened")) as part:
                with self.assertRaisesRegex(ValueError, "frozen candidate/source manifest"):
                    train.score_test(path, pin, root/"does-not-exist.joblib", _pin("model"),
                                     manifest_path, manifest_pin, root/"refused")
            part.assert_not_called()
            self.assertFalse((root/"refused").exists())

    def test_model_deserialization_uses_verified_bytes_without_reopening_changed_path(self):
        class EndAtObservationBoundary(Exception):
            pass
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metadata = root/"metadata";metadata.mkdir()
            path, pin, _ = cohort_fixture.fixture(metadata)
            frozen = b"independently pinned model software fixture"
            model = root/"models.joblib";model.write_bytes(frozen)
            model_pin = hashlib.sha256(frozen).hexdigest()
            source_pins = {"fixture.py": _pin("frozen software fixture")}
            manifest = {"kind": "enterprise_r08_training_manifest", "test_bodies_opened": False,
                        "cohort_index_sha256": pin, "models_sha256": model_pin,
                        "protocol_sha256": inputs.PROTOCOL_SHA256, "source_sha256_utf8_lf": source_pins}
            manifest_path = root/"training-manifest.json"
            manifest_pin = cohort_fixture.write(manifest_path, manifest)
            original_read = train.protected._read
            def read_and_change(candidate, *args, **kwargs):
                raw = original_read(candidate, *args, **kwargs)
                if Path(candidate) == model:
                    # A file may be replaced after successful hash verification.
                    # Inference must consume the bytes whose SHA was reserved.
                    model.write_bytes(b"changed after hash validation")
                return raw
            def deserialize(candidate):
                actual = candidate.read() if hasattr(candidate, "read") else Path(candidate).read_bytes()
                self.assertEqual(actual, frozen, "deserialization reopened unverified model bytes")
                return object()
            with patch.object(train, "_source_pins", return_value=source_pins), \
                    patch.object(train.protected, "_read", side_effect=read_and_change), \
                    patch.object(train.joblib, "load", side_effect=deserialize), \
                    patch.object(train, "validate_bundle"), \
                    patch.object(train, "load_partition", side_effect=EndAtObservationBoundary):
                with self.assertRaises(EndAtObservationBoundary):
                    train.score_test(path, pin, model, model_pin, manifest_path, manifest_pin, root/"output")
            self.assertFalse((root/"output").exists())

    def test_source_change_during_prediction_or_annotation_never_seals_test_report(self):
        for phase in ("prediction", "annotation"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                metadata = root/"metadata";metadata.mkdir()
                path, pin, _ = cohort_fixture.fixture(metadata)
                model = root/"models.joblib";model.write_bytes(b"software model loader fixture")
                model_pin = hashlib.sha256(model.read_bytes()).hexdigest()
                frozen = {"fixture.py": _pin("before execution")}
                changed = {"fixture.py": _pin("changed during execution")}
                current, label_opens = {"pins": frozen}, []
                manifest = {"kind": "enterprise_r08_training_manifest", "test_bodies_opened": False,
                            "cohort_index_sha256": pin, "models_sha256": model_pin,
                            "protocol_sha256": inputs.PROTOCOL_SHA256, "source_sha256_utf8_lf": frozen}
                manifest_path = root/"training-manifest.json"
                manifest_pin = cohort_fixture.write(manifest_path, manifest)
                output = root/"heldout-replay"
                row = {"family_id": "fixture", "window_index": 0, "decision": _decision()}
                def partition(index, name, *, labels=True):
                    if not labels:
                        return {"admitted": [object()], "entries": [_entry("test")]}
                    label_opens.append(True)
                    current["pins"] = changed
                    return {"truth": {("fixture", 0): None}, "provenance": {"kind": "software_fixture_only"}}
                def evaluate(*args, **kwargs):
                    if phase == "prediction":current["pins"] = changed
                    return {"results": [copy.deepcopy(row)]}
                with patch.object(train, "_source_pins", side_effect=lambda: copy.deepcopy(current["pins"])), \
                        patch.object(train.joblib, "load", return_value=object()), \
                        patch.object(train, "validate_bundle"), \
                        patch.object(train, "load_partition", side_effect=partition), \
                        patch.object(train, "evaluate_batch", side_effect=evaluate):
                    with self.assertRaisesRegex(ValueError, "research sources changed"):
                        train.score_test(path, pin, model, model_pin, manifest_path, manifest_pin, output)
                self.assertTrue((output/"predictions-before-labels.json").is_file())
                self.assertFalse((output/"report.json").exists())
                self.assertEqual(label_opens, [] if phase == "prediction" else [True])

    def test_source_change_during_support_refusal_never_seals_training_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metadata = root/"metadata";metadata.mkdir()
            path, pin, _ = cohort_fixture.fixture(metadata)
            part = {"entries": [_entry("train")], "admitted": [object()],
                    "provenance": {"kind": "software_fixture_only"}, "truth": {}}
            empty = [{"family_id": "observed", "window_index": 0, "features": None}]
            output = root/"refusal"
            with patch.object(train, "_source_pins", side_effect=[{"fixture.py": _pin("before")}, {"fixture.py": _pin("after")}]), \
                    patch.object(train, "load_partition", return_value=part), \
                    patch.object(train, "prepare_features", return_value=empty):
                with self.assertRaisesRegex(ValueError, "research sources changed during fitting"):
                    train.fit(path, pin, output)
            self.assertFalse((output/"training-manifest.json").exists())
            self.assertFalse((output/"models.joblib").exists())


class SourceInventoryTests(unittest.TestCase):
    def test_ci_local_venv_and_generated_non_utf8_fixtures_are_not_project_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code = b"print('project')\r\n"
            (root/"enterprise_train_r08.py").write_bytes(code)
            (root/"config").mkdir()
            (root/"config/protocol.json").write_bytes(b'{"protocol":1}\n')
            for name in (".venv", "venv", "__pycache__", "data", "results"):
                (root/name/"nested").mkdir(parents=True)
                (root/name/"nested/non_utf8_fixture.py").write_bytes(b"\xa4\x00not-project-source")
            with patch.object(train, "__file__", str(root/"enterprise_train_r08.py")):
                pins = train._source_pins()
            self.assertEqual(pins, {
                "enterprise_train_r08.py": hashlib.sha256(code.replace(b"\r\n", b"\n")).hexdigest(),
                "config/protocol.json": hashlib.sha256(b'{"protocol":1}\n').hexdigest()})


if __name__ == "__main__":
    unittest.main()
