import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from receipt_labels_r08a import (ORACLE_KIND, PROTOCOL_SHA256, OperatorReviewedTimeline, load_reviewed_timeline,
                                load_target_contract, project_admitted_receipts, resolve_receipt_labels)


def raw(value):return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
def sha(value):return hashlib.sha256(value).hexdigest()
def bracket(low, high=None):return {"lower_epoch": low, "upper_epoch": low if high is None else high}


class ReceiptLabelTests(unittest.TestCase):
    def setUp(self):
        self.binding = {"entity_id": "employee1", "session_id": "actual-session", "target_scope": "DMZ-INTERNAL"}
        self.evidence = {"binding": b"fixture independently reviewed binding",
                         "discovery": b"fixture independently reviewed actual discovery outcome",
                         "remote": b"fixture independently reviewed actual remote session outcome"}
        self.pins = {key: sha(value) for key, value in self.evidence.items()}
        self.oracle = {"schema_version": 1, "kind": ORACLE_KIND, "target_contract_sha256": PROTOCOL_SHA256,
            "ontology_id": "lab02-q0-q5-v09", "reference_clock_id": "reference-1",
            "evidence_sha256": self.pins, "episodes": [{"episode_id": "episode-1", "binding": self.binding,
                "binding_evidence_ref": "binding", "end_bracket": bracket(100, 101), "phases": [
                    {"interval_id": "discovery-interval", "state_label": 3, "entry_bracket": bracket(10, 11),
                     "entry_evidence_refs": ["discovery"], "controlled_foothold_assumption": True},
                    {"interval_id": "remote-interval", "state_label": 4, "entry_bracket": bracket(30, 32),
                     "entry_evidence_refs": ["remote"], "controlled_foothold_assumption": True}]}]}

    def timeline(self, oracle=None, **kwargs):
        payload = raw(self.oracle if oracle is None else oracle)
        return load_reviewed_timeline(payload, sha(payload), evidence_bytes=self.evidence,
            independently_reviewed_evidence_pins=self.pins, external_review_id="fixture-review-not-live", **kwargs)

    def projection(self, anchors, *, clock=True, binding=None):
        rows = []
        for index, value in enumerate(anchors):
            low, high = (value, value) if isinstance(value, (int, float)) else value
            rows.append({"family_id": "same-family", "window_index": index,
                "binding": self.binding if binding is None else binding,
                "run_start_epoch": 0,
                "original_receipt_epoch": (low+high)/2, "anchor_bracket": bracket(low, high), "clock_verified": clock})
        return {"schema_version": 1, "kind": "original_receipt_anchor_projection_r08a",
            "windows_sha256": "a"*64, "reference_clock_id": "reference-1", "observations": rows}

    def resolve(self, anchors, **kwargs):
        payload = raw(self.projection(anchors, **kwargs))
        return resolve_receipt_labels(self.timeline(), payload, sha(payload))["labels"]

    def test_frozen_contract_is_readable(self):
        self.assertEqual(load_target_contract()["protocol_id"], "lab02-enterprise-state-r08a-receipt-memory")

    def test_actual_transition_brackets_not_future_case_label(self):
        rows = self.resolve([9, 10, 11, 29, 30, 31, 32, 99, 100, 101])
        self.assertEqual([row["state_label"] for row in rows], [None, None, 3, 3, None, None, 4, 4, None, None])
        self.assertEqual(rows[0]["unknown_reason"], "outside_confirmed_episode")
        self.assertEqual(rows[5]["unknown_reason"], "transition_time_uncertain")
        self.assertEqual(rows[-1]["unknown_reason"], "outside_confirmed_episode")

    def test_entire_anchor_bracket_must_fit(self):
        self.assertEqual([row["state_label"] for row in self.resolve([(28, 29), (29, 30), (31, 33), (32, 33)])],
                         [3, None, None, 4])

    def test_idle_keeps_episode_phase_but_end_is_not_q0(self):
        self.assertEqual([row["state_label"] for row in self.resolve([40, 90, 102, 200])], [4, 4, None, None])

    def test_missing_detector_q4_facts_does_not_erase_oracle_truth(self):
        # No detector facts, scores, gates or classifier are inputs to resolver.
        self.assertEqual(self.resolve([40])[0]["state_label"], 4)

    def test_clock_missing_does_not_manufacture_benign(self):
        row = self.resolve([40], clock=False)[0]
        self.assertIsNone(row["state_label"])
        self.assertEqual(row["unknown_reason"], "clock_unverified")

    def test_wrong_clock_domain_is_unknown(self):
        projection = self.projection([40]);projection["reference_clock_id"] = "different-clock"
        payload = raw(projection)
        row = resolve_receipt_labels(self.timeline(), payload, sha(payload))["labels"][0]
        self.assertEqual(row["unknown_reason"], "clock_unverified")

    def test_entity_session_scope_do_not_cross(self):
        other = dict(self.binding, session_id="different-session")
        self.assertEqual(self.resolve([40], binding=other)[0]["unknown_reason"], "outside_confirmed_episode")

    def test_parallel_episodes_do_not_choose_maximum_q(self):
        oracle = copy.deepcopy(self.oracle);second = copy.deepcopy(oracle["episodes"][0])
        second["episode_id"] = "parallel"
        for phase in second["phases"]:phase["interval_id"] += "-parallel"
        second["phases"][1]["state_label"] = 5
        oracle["episodes"].append(second)
        payload = raw(self.projection([40]));row = resolve_receipt_labels(self.timeline(oracle), payload, sha(payload))["labels"][0]
        self.assertIsNone(row["state_label"])
        self.assertEqual(row["unknown_reason"], "ambiguous_episode_binding")

    def test_plan_without_reviewed_outcome_does_not_advance(self):
        oracle = copy.deepcopy(self.oracle);oracle["episodes"][0]["phases"][1]["entry_evidence_refs"] = []
        with self.assertRaisesRegex(ValueError, "actual phase-entry evidence"):self.timeline(oracle)

    def test_oracle_byte_tamper_refuses_instead_of_unknown(self):
        payload = raw(self.oracle)
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            load_reviewed_timeline(payload+b" ", sha(payload), evidence_bytes=self.evidence,
                independently_reviewed_evidence_pins=self.pins, external_review_id="fixture")

    def test_reviewed_evidence_bytes_cannot_be_replaced(self):
        changed = dict(self.evidence, remote=b"different outcome");payload = raw(self.oracle)
        with self.assertRaisesRegex(ValueError, "evidence byte mismatch"):
            load_reviewed_timeline(payload, sha(payload), evidence_bytes=changed,
                independently_reviewed_evidence_pins=self.pins, external_review_id="fixture")

    def test_immutable_timeline_does_not_follow_mutated_caller_dicts(self):
        timeline = self.timeline();self.oracle["episodes"][0]["phases"][1]["state_label"] = 5
        self.pins["remote"] = "b"*64
        payload = raw(self.projection([40]))
        self.assertEqual(resolve_receipt_labels(timeline, payload, sha(payload))["labels"][0]["state_label"], 4)

    def test_delayed_inference_is_not_a_label_time_input(self):
        projection = self.projection([29]);projection["observations"][0]["decision_time_epoch"] = 40
        payload = raw(projection)
        with self.assertRaisesRegex(ValueError, "closed schema"):
            resolve_receipt_labels(self.timeline(), payload, sha(payload))

    def test_foothold_assumption_must_be_disclosed(self):
        oracle = copy.deepcopy(self.oracle);oracle["episodes"][0]["phases"][0]["controlled_foothold_assumption"] = False
        with self.assertRaisesRegex(ValueError, "foothold assumption"):self.timeline(oracle)

    def test_future_receipt_does_not_rewrite_previous_label(self):
        self.assertEqual(self.resolve([29])[0], self.resolve([29, 40])[0])

    def test_q0_requires_explicit_reviewed_benign_episode(self):
        oracle = copy.deepcopy(self.oracle);oracle["episodes"][0]["phases"][0]["state_label"] = 0
        oracle["episodes"][0]["phases"][0]["controlled_foothold_assumption"] = False
        payload = raw(self.projection([20]))
        self.assertEqual(resolve_receipt_labels(self.timeline(oracle), payload, sha(payload))["labels"][0]["state_label"], 0)

    def test_conditional_oracle_is_not_reported_as_native_admission(self):
        payload = raw(self.projection([40]));result = resolve_receipt_labels(self.timeline(), payload, sha(payload))
        self.assertFalse(result["independent_native_admission_performed"])
        self.assertEqual(result["trust_scope"], "conditional_on_external_outcome_binding_and_clock_review")

    def test_direct_constructor_cannot_skip_review_loader(self):
        with self.assertRaisesRegex(ValueError, "review loader"):
            OperatorReviewedTimeline(raw(self.oracle), sha(raw(self.oracle)), (), "self-asserted")

    def test_sequential_episodes_keep_distinct_reset_and_clock_keys(self):
        oracle = copy.deepcopy(self.oracle);second = copy.deepcopy(oracle["episodes"][0])
        second["episode_id"] = "episode-2";second["end_bracket"] = bracket(200)
        second["phases"] = [dict(second["phases"][0], interval_id="new-episode-discovery", entry_bracket=bracket(110))]
        oracle["episodes"].append(second)
        payload = raw(self.projection([99, 110]));result = resolve_receipt_labels(self.timeline(oracle), payload, sha(payload))
        left, right = result["labels"]
        self.assertEqual([left["state_label"], right["state_label"]], [4, 3])
        self.assertNotEqual(left["oracle_episode_ref"], right["oracle_episode_ref"])
        self.assertEqual(left["episode_binding_ref"], right["episode_binding_ref"])
        self.assertEqual(left["binding"], self.binding)
        self.assertEqual(result["reference_clock_id"], "reference-1")
        self.assertEqual(left["run_start_epoch"], 0)

    def test_missing_binding_is_unknown_without_an_invented_identity(self):
        projection = self.projection([40]);projection["observations"][0]["binding"] = None
        payload = raw(projection);row = resolve_receipt_labels(self.timeline(), payload, sha(payload))["labels"][0]
        self.assertIsNone(row["state_label"])
        self.assertIsNone(row["binding"])
        self.assertEqual(row["unknown_reason"], "ambiguous_episode_binding")


class AdmittedReceiptProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_enterprise_inputs_r08 import EnterpriseInputTests
        cls.source = EnterpriseInputTests(methodName="runTest")
        cls.source.setUpClass()

    @classmethod
    def tearDownClass(cls):cls.source.tearDownClass()

    def inputs(self, folder):
        import enterprise_inputs_r08 as inputs
        rows, profile, native, authorization = self.source.loaded(Path(folder))
        batch = inputs.admit_inputs(rows, profile, authorization, native)
        windows_raw = Path(folder, "prepared", "windows.jsonl").read_bytes()
        bindings = {"schema_version": 1, "kind": "externally_reviewed_clock_scope_bindings_r08a",
            "windows_sha256": sha(windows_raw), "reference_clock_id": "reference-clock-fixture",
            "bindings": [{"family_id": row["family_id"], "window_index": row["window_index"],
                "binding": {"entity_id": "qa_tr", "session_id": "fixture-session", "target_scope": "DMZ"},
                "clock_verified": True, "clock_error_before_s": .02, "clock_error_after_s": .03} for row in rows]}
        return batch, windows_raw, bindings

    def project(self, batch, windows, bindings):
        binding_raw = raw(bindings)
        return project_admitted_receipts(batch, windows, sha(windows), reviewed_bindings_raw=binding_raw,
                                        reviewed_bindings_sha256=sha(binding_raw))

    def test_anchor_is_actual_max_original_receipt_not_capture_or_inference_end(self):
        with tempfile.TemporaryDirectory() as folder:
            batch, windows, bindings = self.inputs(folder)
            result = self.project(batch, windows, bindings)
            for original, projected in zip(batch.records, result["observations"]):
                expected = original["run_start_epoch"]+max(event["received_s"] for event in original["events"])
                self.assertEqual(projected["original_receipt_epoch"], expected)
                self.assertEqual(projected["run_start_epoch"], original["run_start_epoch"])
                self.assertAlmostEqual(projected["anchor_bracket"]["lower_epoch"], expected-.02)
                self.assertAlmostEqual(projected["anchor_bracket"]["upper_epoch"], expected+.03)

    def test_retimed_jsonl_cannot_replace_protected_first_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            batch, windows, bindings = self.inputs(folder)
            changed = copy.deepcopy(batch.records);changed[0]["events"][0]["received_s"] += 100
            changed_raw = b"\n".join(raw(row) for row in changed)+b"\n"
            bindings["windows_sha256"] = sha(changed_raw)
            with self.assertRaisesRegex(ValueError, "differ from loader-admitted"):
                self.project(batch, changed_raw, bindings)

    def test_plain_dict_cannot_skip_source_admission(self):
        with self.assertRaisesRegex(ValueError, "protected admitted"):
            self.project({}, b"{}\n", {})

    def test_each_window_keeps_missing_binding_and_clock_status(self):
        with tempfile.TemporaryDirectory() as folder:
            batch, windows, bindings = self.inputs(folder)
            bindings["bindings"][0]["binding"] = None
            bindings["bindings"][0]["clock_verified"] = False
            row = self.project(batch, windows, bindings)["observations"][0]
            self.assertIsNone(row["binding"])
            self.assertFalse(row["clock_verified"])

    def test_foreign_window_binding_cannot_be_substituted(self):
        with tempfile.TemporaryDirectory() as folder:
            batch, windows, bindings = self.inputs(folder)
            bindings["bindings"][0]["family_id"] = "other-family"
            with self.assertRaisesRegex(ValueError, "missing original window binding"):
                self.project(batch, windows, bindings)


if __name__ == "__main__":unittest.main()
