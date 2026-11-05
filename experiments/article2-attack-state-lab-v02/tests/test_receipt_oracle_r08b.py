"""Receipt/entity oracle boundaries; fixtures do not establish real accuracy."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

import receipt_oracle_r08b as oracle


def bracket(low, high=None):return {"lower_epoch": low, "upper_epoch": low if high is None else high}


class EntityReceiptOracleTests(unittest.TestCase):
    def setUp(self):
        self.binding = {"entity_id": "entity-r08b-public-session", "server_session_id": "real-server-session", "target_scope_id": "DMZ"}
        self.evidence = {"binding": b"externally reviewed public session binding fixture", "benign": b"reviewed benign activity fixture",
                         "discovery": b"reviewed actual discovery outcome fixture", "remote": b"reviewed actual lateral outcome fixture"}
        self.kinds = {"binding": "public_entity_binding", "benign": "confirmed_benign_activity", "discovery": "observed_outcome", "remote": "observed_outcome"}
        self.pins = {ref: oracle.sha(raw) for ref, raw in self.evidence.items()}
        self.document = {"schema_version": 1, "kind": oracle.ORACLE_KIND, "target_contract_sha256": oracle.PROTOCOL_SHA256,
            "ontology_id": oracle.ONTOLOGY, "reference_clock_id": "reference-clock", "evidence_sha256": self.pins,
            "episodes": [{"episode_id": "private-reviewed-episode", "binding": self.binding, "binding_evidence_ref": "binding",
                "end_bracket": bracket(100, 101), "phases": [
                    {"interval_id": "benign-interval", "state_label": 0, "entry_bracket": bracket(1), "entry_evidence_refs": ["benign"], "controlled_foothold_assumption": False},
                    {"interval_id": "discovery-interval", "state_label": 3, "entry_bracket": bracket(11), "entry_evidence_refs": ["discovery"], "controlled_foothold_assumption": True},
                    {"interval_id": "remote-interval", "state_label": 4, "entry_bracket": bracket(30, 32), "entry_evidence_refs": ["remote"], "controlled_foothold_assumption": True}]}]}

    def timeline(self, document=None):
        raw = oracle.encoded(self.document if document is None else document)
        return oracle.load_reviewed_timeline(raw, oracle.sha(raw), evidence_bytes=self.evidence,
            independently_reviewed_evidence_pins=self.pins, evidence_kinds=self.kinds, external_review_id="software-fixture-not-real-review")

    def projection(self, anchors, *, raw_anchors=None, scope="single_phase_confirmed", clock=True):
        rows = []
        for number, anchor in enumerate(anchors):
            low, high = anchor if isinstance(anchor, tuple) else (anchor, anchor)
            complete = (low+high)/2;raw_first = complete if raw_anchors is None else raw_anchors[number]
            event_id = "actual-event-"+str(number)
            rows.append({"sample_id": "sample-"+str(number), "family_id": "public-source-family", "window_index": number,
                "event_ids": [event_id], "binding": self.binding, "entity_scope_status": scope,
                "quality_tiers": ["verified_authenticated_session"], "actor_multiplicities": ["one_authenticated_session"],
                "run_start_epoch": 0, "raw_first_receipt_epochs": {event_id: raw_first},
                "proof_complete_first_receipt_epochs": {event_id: complete}, "original_receipt_epoch": raw_first,
                "proof_complete_receipt_epoch": complete, "anchor_bracket": bracket(low, high), "clock_verified": clock})
        return {"schema_version": 1, "kind": oracle.PROJECTION_KIND, "protocol_sha256": oracle.PROTOCOL_SHA256,
            "windows_sha256": "a"*64, "reference_clock_id": "reference-clock", "observations": rows}

    def resolve(self, anchors, **kwargs):
        projection = self.projection(anchors, **kwargs);raw = oracle.encoded(projection)
        return oracle.resolve_receipt_labels(self.timeline(), raw, oracle.sha(raw))["labels"]

    def test_frozen_protocol_and_causal_complete_proof_not_raw_anchor(self):
        self.assertEqual(oracle.load_protocol()["ontology"]["labels_kind"], oracle.LABEL_KIND)
        row = self.resolve([12], raw_anchors=[10])[0]
        self.assertEqual(row["state_label"], 3)
        self.assertEqual(row["original_receipt_epoch"], 10)
        self.assertEqual(row["proof_complete_receipt_epoch"], 12)

    def test_full_uncertainty_bracket_and_exclusive_end(self):
        rows = self.resolve([0, 1, 10, 11, 29, 30, 31, 32, 99, 100, 101, (29, 30), (31, 33)])
        self.assertEqual([row["state_label"] for row in rows], [None, 0, 0, 3, 3, None, None, 4, 4, None, None, None, None])
        self.assertEqual(rows[6]["unknown_reason"], "transition_time_uncertain")
        self.assertEqual(rows[-3]["unknown_reason"], "outside_confirmed_episode")

    def test_unknown_clock_mixed_entity_or_unreviewed_scope_never_q0(self):
        for kwargs, reason in (({"clock": False}, "clock_unverified"), ({"scope": "mixed_actor_ambiguous"}, "mixed_actor_scope"),
                               ({"scope": "unreviewed"}, "unreviewed_entity_scope")):
            row = self.resolve([5], **kwargs)[0]
            self.assertIsNone(row["state_label"]);self.assertEqual(row["unknown_reason"], reason)

    def test_q0_requires_explicit_reviewed_benign_outcome(self):
        self.kinds["benign"] = "observed_outcome"
        with self.assertRaisesRegex(ValueError, "confirmed benign"):self.timeline()

    def test_plan_failed_proof_and_missing_outcome_never_establish_phase(self):
        for mode in ("plan", "failed", "missing"):
            with self.subTest(mode=mode):
                self.setUp()
                if mode == "missing":self.document["episodes"][0]["phases"][1]["entry_evidence_refs"] = []
                else:
                    self.evidence["discovery"] = oracle.encoded({"kind": "operator_case_plan_not_estimator_input_or_observed_truth"} if mode == "plan" else {"status": "failed_or_refused_preserved"})
                    self.pins["discovery"] = oracle.sha(self.evidence["discovery"])
                with self.assertRaises(ValueError):self.timeline()

    def test_private_phase_persists_without_detector_scores_or_future_case_label(self):
        rows = self.resolve([40, 95, 102])
        self.assertEqual([row["state_label"] for row in rows], [4, 4, None])
        self.assertEqual(rows[0]["binding"], self.binding)

    def test_failed_oracle_can_be_retained_as_unknown_without_dropping_observations(self):
        self.evidence = {"failed": oracle.encoded({"status": "failed_or_refused_preserved", "kind": "independent_outcome_fixture"})}
        self.pins = {"failed": oracle.sha(self.evidence["failed"])};self.kinds = {"failed": "unconfirmed_outcome"}
        self.document["evidence_sha256"] = self.pins;self.document["episodes"] = []
        row = self.resolve([5])[0]
        self.assertIsNone(row["state_label"]);self.assertEqual(row["unknown_reason"], "missing_oracle_outcome")

    def test_parallel_episode_does_not_pick_maximum_phase(self):
        other = copy.deepcopy(self.document["episodes"][0]);other["episode_id"] += "-parallel"
        for phase in other["phases"]:phase["interval_id"] += "-parallel"
        self.document["episodes"].append(other)
        self.assertEqual(self.resolve([40])[0]["unknown_reason"], "ambiguous_episode_binding")

    def test_original_event_raw_and_complete_receipts_cannot_be_rewritten(self):
        projection = self.projection([12], raw_anchors=[10]);projection["observations"][0]["proof_complete_receipt_epoch"] = 13
        raw = oracle.encoded(projection)
        with self.assertRaises(ValueError):oracle.resolve_receipt_labels(self.timeline(), raw, oracle.sha(raw))


class AdmittedPublicEntityProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_continuous_native_r08b as source
        source.ContinuousNativeR08bTests.setUpClass()
        cls.source_module = source;cls.source = source.ContinuousNativeR08bTests(methodName="runTest")
        cls.temporary = tempfile.TemporaryDirectory(prefix="entity-oracle-admission-fixture-")
        cls.root = Path(cls.temporary.name)
        values, _, cls.output = cls.source.load(cls.root, cls.source.index(cls.root))
        from enterprise_inputs_r08 import admit_inputs
        cls.batch = admit_inputs(values[0], values[1], values[4], values[2])
        cls.windows = (cls.output/"windows.jsonl").read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup();cls.source_module.ContinuousNativeR08bTests.tearDownClass()

    def review(self):
        from enterprise_features_r08b import entity_views
        import continuous_native_r08b as ingress
        rows = []
        for view in entity_views(self.batch):
            public = [ingress.get_public_entity_binding(self.batch.authorization, identifier) for identifier in view["event_ids"]]
            key = oracle.public_key(public[0]);binding = None if key is None else dict(zip(("entity_id", "server_session_id", "target_scope_id"), key))
            details = self.batch.authorization.provenance["events"]
            error = max(details[identifier]["clock_uncertainty_s"] for identifier in view["event_ids"])+.001
            rows.append({"sample_id": view["sample_id"], "family_id": view["family_id"], "window_index": view["window_index"],
                "event_ids": view["event_ids"], "binding": binding, "entity_scope_status": "single_phase_confirmed" if binding else "mixed_actor_ambiguous",
                "clock_verified": True, "clock_error_before_s": error, "clock_error_after_s": error,
                "event_clock_proofs": {identifier: {key: details[identifier][key] for key in
                    ("source_clock_sha256", "clock_receipt_sha256", "reference_clock_id")} for identifier in view["event_ids"]}})
        return {"schema_version": 1, "kind": oracle.BINDING_KIND, "protocol_sha256": oracle.PROTOCOL_SHA256,
            "windows_sha256": oracle.sha(self.windows), "reference_clock_id": self.source_module.CLOCK, "bindings": rows}

    def project(self, review):
        raw = oracle.encoded(review)
        return oracle.project_admitted_receipts(self.batch, self.windows, oracle.sha(self.windows),
            reviewed_bindings_raw=raw, reviewed_bindings_sha256=oracle.sha(raw))

    def test_actual_source_views_and_receipts_are_shared_with_runtime(self):
        from enterprise_features_r08b import entity_views
        projected = self.project(self.review())["observations"]
        views = entity_views(self.batch)
        self.assertEqual([row["sample_id"] for row in projected], [row["sample_id"] for row in views])
        for row, view in zip(projected, views):
            self.assertEqual(set(row["event_ids"]), set(view["event_ids"]))
            self.assertAlmostEqual(row["proof_complete_receipt_epoch"], view["run_start_epoch"]+view["model_asof_s"])
            self.assertLessEqual(row["original_receipt_epoch"], row["proof_complete_receipt_epoch"])

    def test_private_agent_substitution_wrong_events_or_clock_proof_refuse(self):
        for mode in ("agent", "events", "clock", "error"):
            with self.subTest(mode=mode):
                review = self.review();row = review["bindings"][0]
                if mode == "agent":row["binding"]["entity_id"] = "private-designated-agent"
                elif mode == "events":row["event_ids"][0] = "not-actually-passed"
                elif mode == "clock":next(iter(row["event_clock_proofs"].values()))["source_clock_sha256"] = "a"*64
                else:row["clock_error_before_s"] = 0
                with self.assertRaises(ValueError):self.project(review)

    def test_same_public_session_can_still_have_mixed_private_actor_scope(self):
        review = self.review();review["bindings"][0]["entity_scope_status"] = "mixed_actor_ambiguous"
        row = self.project(review)["observations"][0]
        self.assertEqual(row["entity_scope_status"], "mixed_actor_ambiguous")

    def test_plain_dict_cannot_replace_typed_admission(self):
        with self.assertRaisesRegex(ValueError, "protected admitted"):
            oracle.project_admitted_receipts({}, b"{}", "a"*64, reviewed_bindings_raw=b"{}", reviewed_bindings_sha256="b"*64)


if __name__ == "__main__":unittest.main()
