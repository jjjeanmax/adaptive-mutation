"""Genuine signed SOFTWARE J prefixes: causal gap quality, never accuracy."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB / "deployment/eve-ng-operator"),
               str(LAB / "deployment/corporate-services-v4"), str(Path(__file__).parent)]
import native_development_collection_v4j as collection
import source_opportunity_quality_v4j as quality
import development_prefix_replay_v4j as prefix
import entity_runtime_v4j as runtime
import test_native_development_collection_v4j as fixture


class SourceOpportunityQualityV4jTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.NativeCollectionV4jTests.setUpClass()
        cls.fixture = fixture.NativeCollectionV4jTests("runTest")
        cls.fixture.setUp()
        from quality_clock_fixture441 import pace_software_clock
        pace_software_clock(cls.fixture.h)
        def repeated_native_activity(asset, index):
            # Keep several genuine observations after the deliberately wider
            # gap so memory segmentation is tested on a nonempty later segment.
            if index not in set(range(1, 8)):
                return
            source = cls.fixture.h.f.f
            rows = source.native[asset]
            event = copy.deepcopy(next(r for r in rows if r["operation"] == "discovery_action"))
            instant = cls.fixture.h.f.timer.perf() - .01
            delta = instant - event["occurred_epoch"]
            for name in event:
                if name.endswith("epoch"):
                    event[name] += delta
                elif name.endswith("monotonic_ns") or name == "monotonic_ns":
                    event[name] += round(delta * 1e9)
            rows.append(event)
            source.journals[asset] = source.journal(asset)
            origin = source.profile["native_delegated_admission_v3"]["run_origin_epoch"] + .2
            source.audits[asset] += source.syscall(63, 100 + index, instant - origin - .004,
                pid=223 if asset == "INTERNAL" else 123, ppid=200 if asset == "INTERNAL" else 100)
        cls.fixture.h.source_hook = repeated_native_activity
        # A 2.374s handoff can be late between two registered decision ticks
        # without making either tick ineligible on a fast host. Span a whole
        # 2s decision period so this integration fixture genuinely exercises a
        # missing observation; preserve all original receipts and hard bounds.
        cls.fixture.delay_handoff(3, 4.374)
        cls.result = cls.fixture.collect()
        if cls.result.status != collection.COMPLETE:
            raise AssertionError((cls.result.directory / "result.json").read_text())
        cls.pins = cls.fixture.h.pins(cls.result)
        cls.outer_pin = hashlib.sha256(Path(collection.__file__).read_bytes()).hexdigest()
        with patch.object(collection, "_providers", return_value=fixture.original_tests.engine):
            cls.recipe = prefix.build_prefix_reservation(cls.result.directory,
                verification_pins=cls.pins, expected_outer_module_sha256=cls.outer_pin)
        cls.quality = cls.recipe.source_quality
        cls.replay = cls.recipe.run()
        cls.projected = cls.recipe.project(cls.replay)

    @classmethod
    def tearDownClass(cls):
        cls.fixture.doCleanups()
        fixture.NativeCollectionV4jTests.tearDownClass()

    def identity(self):
        record = self.quality.record()
        return {**record["run"], "source_family": "native_delegated",
                "session_source_epoch": record["source_epochs"][0],
                "public_entity_id": "software-entity", "server_session_id": "software-SID",
                "target_scope_id": "software-scope"}

    def test_actual_dense_prefix_factory_retains_originals_and_no_future_gap_leak(self):
        record = self.quality.record()
        self.assertEqual(len(record["actual_pairs"]), 20)
        self.assertEqual(record["actual_pairs"][3]["planned_slot_index"], 2)
        self.assertEqual(record["actual_pairs"][4]["planned_slot_index"], 5)
        before = record["actual_pairs"][3]
        recovered = record["actual_pairs"][4]
        self.assertEqual([r["planned_slot_index"] for r in before["opportunities_snapshot"]], list(range(3)))
        skip = next(b for b in record["memory_break_events"] if b["kind"] == "missed_nominal_source_opportunity")
        self.assertEqual(skip["known_at_epoch"], recovered["available_epoch"])
        self.assertGreater(skip["known_at_epoch"], before["available_epoch"])
        self.assertFalse(record["formal_capture_authorized"])
        self.assertEqual(self.replay.authorized_record()["logical_result"]["refusals"], [])
        self.assertEqual(self.recipe.provenance["prefixes"][-1]["source_clock_pairs_by_asset"], {"DMZ": 21, "INTERNAL": 21})

    def test_callback_at_tick_is_unavailable_and_later_prefix_never_backfills(self):
        record = self.quality.record()
        ident = self.identity()
        pair = record["actual_pairs"][3]
        past = self.quality.assess(ident, pair["available_epoch"])
        self.assertNotEqual(past["latest_actual_query_index"], 3)
        future = self.quality.assess(ident, record["actual_pairs"][4]["available_epoch"] + .0001)
        self.assertEqual(future["latest_actual_query_index"], 4)
        self.assertEqual(self.quality.assess(ident, pair["available_epoch"]), past)
        self.assertFalse(past["later_prefix_backfills_this_decision"])
        # Equality at the preceding tick is not already consumed: that callback
        # was unavailable at that tick, so its break applies at the next one.
        recovery = record["actual_pairs"][4]["available_epoch"]
        self.assertTrue(self.quality.breaks_between(ident, recovery, recovery + 2.))

    def test_projected_empty_or_gapped_ticks_are_explicit_unknown_not_q0(self):
        record = self.projected.record()
        ticks = record["registered_source_quality_ticks"]
        self.assertTrue(ticks)
        gaps = [r for r in ticks if not r["source_quality"]["eligible"]]
        self.assertTrue(gaps)
        self.assertTrue(all(r["state"] is None and r["accepted"] is False and
                            r["missing_is_q0"] is False and r["synthetic_feature_created"] is False for r in gaps))
        self.assertEqual(len(self.projected.observations()), len(self.projected._base.observations()))
        self.assertTrue(record["quality_applied_before_memory"])
        self.assertFalse(record["formal_capture_authorized"])
        with self.assertRaisesRegex(ValueError, "factory_required"):
            quality.VerifiedSourceOpportunityQualityV4j(record, self.quality.batch())

    def test_gap_segmentation_happens_before_fusion_and_does_not_reset_API(self):
        # Exercise the actual projected native windows and sealed quality.
        # The SOFTWARE scoring spy records numerical call boundaries only; no
        # scores from this test are a fitted or measured model artifact.
        calls = []
        def numerical_spy(model, memory, observations, *, public_contexts, variant, allow_software_fixture):
            values = [o.record() for o in observations]
            calls.append([v["feature_id"] for v in values])
            return {"rows": [{"feature_id": v["feature_id"], "identity": v["identity"],
                "entity_key": runtime.original_memory.estimator.observation_key(v),
                "timing": v["timing"], "reasons": [], "temporal_diagnostics": {},
                "candidate_state": 1, "applicable": True,
                "final_uncalibrated_distribution": [0., 1., 0., 0., 0., 0.]} for v in values]}
        with patch.object(runtime.original_memory, "variant_sha256", return_value="a" * 64), \
             patch.object(runtime.original_memory, "score", side_effect=numerical_spy):
            output = runtime.score(None, None, self.projected,
                public_contexts=[{}] * len(self.projected.observations()), variant="elapsed_memory", allow_software_fixture=True)
        by_id = {o.record()["feature_id"]: o.record() for o in self.projected.observations()}
        for call in calls:
            for first, second in zip(call, call[1:]):
                a, b = by_id[first], by_id[second]
                self.assertEqual(runtime._breaks(a["identity"], a["timing"]["scheduled_decision_epoch"],
                    b["timing"]["scheduled_decision_epoch"], self.projected.qualities()), [])
        for row in output["rows"]:
            if not row["J_source_quality"]["eligible"]:
                self.assertFalse(row["applicable"])
                self.assertIsNone(row["final_uncalibrated_distribution"])
                self.assertIsNone(row["candidate_state"])
        self.assertTrue(any(r["J_memory_break_events"] for r in output["rows"]))
        self.assertTrue(any(len(call) > 1 for call in calls))
        api = {**self.identity(), "source_family": "api"}
        self.assertEqual(runtime._breaks(api, 1., 10000., self.projected.qualities()), [])
        self.assertTrue(runtime._quality(api, 10000., self.projected.qualities())["eligible"])

    def test_TRAIN_selection_and_memory_pairs_keep_components_and_apply_same_public_breaks(self):
        from test_entity_estimator_v4 import CTX
        observations = self.projected.observations()
        annotations = [{"feature_id": o.record()["feature_id"], "partition": "train", "state_label": i % 6,
            "component_id": "SOFTWARE-one-original-component", "public_context": dict(CTX)} for i, o in enumerate(observations)]
        digest = runtime.reference.training_digest(observations, annotations)
        selected, selected_annotations, selection = runtime.training_selection([self.projected], annotations,
            expected_original_TRAIN_digest=digest)
        streams, report = runtime.training_memory_streams([self.projected], annotations,
            expected_original_TRAIN_digest=digest)
        original_streams = runtime.original_memory.streams(selected, selected_annotations)
        self.assertGreater(report["public_source_gap_discontinuities"], 0)
        self.assertEqual([s["dependence_groups"] for s in streams], [s["dependence_groups"] for s in original_streams])
        self.assertEqual(sum(len(s["samples"]) for s in streams), len(selected))
        self.assertEqual({a["component_id"] for a in selected_annotations}, {"SOFTWARE-one-original-component"})
        self.assertFalse(selection["TRAIN_only_normalization_or_support_minima_changed"])
        self.assertFalse(report["optimizer_or_minimum_pair_support_changed"])
        changed = copy.deepcopy(annotations); changed[0]["partition"] = "test"
        with self.assertRaisesRegex(ValueError, "non_TRAIN"):
            runtime.training_selection([self.projected], changed, expected_original_TRAIN_digest=digest)


class NoGapNumericalControlsV4jTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_entity_runtime_v4 as api_fixture
        import test_entity_estimator_v4 as numeric_fixture
        import test_reference_crossfit_v4 as reference_fixture
        api_fixture.EntityRuntimeV4Tests.setUpClass()
        cls.api = api_fixture.EntityRuntimeV4Tests("runTest"); cls.api.setUp()
        replay, batch, journal = cls.api.prepared()
        cls.projected = runtime.project(replay, source_qualities=[], API_full_source_pairs=[(batch, journal)])
        cls.context = numeric_fixture.CTX
        clock = cls.projected.observations()[0].record()["identity"]["reference_clock_id"]
        software_window = numeric_fixture.window
        def same_clock_window(*args, **kwargs):
            return software_window(*args, **{**kwargs, "clock": clock})
        with patch.object(numeric_fixture, "window", same_clock_window), patch.object(reference_fixture, "window", same_clock_window):
            observations, annotations = numeric_fixture.fixture()
        cls.model = numeric_fixture.fitted(observations, annotations, reference_clock_id=clock)
        cls.memory = runtime.original_memory.fit(cls.model, observations, annotations, partition="train",
            expected_train_digest=runtime.reference.training_digest(observations, annotations),
            provenance={"cohort_index_sha256": "a" * 64, "source_inventory_sha256": "b" * 64, "oracle_inventory_sha256": "c" * 64})

    @classmethod
    def tearDownClass(cls):
        import test_entity_runtime_v4 as api_fixture
        cls.api.doCleanups()
        api_fixture.EntityRuntimeV4Tests.tearDownClass()

    def test_unaffected_API_raw_static_memory_reproduce_original_numerical_results(self):
        observations = self.projected.observations()
        for variant in runtime.original_memory.VARIANTS:
            with self.subTest(variant=variant):
                options = {"public_contexts": [self.context] * len(observations), "variant": variant, "allow_software_fixture": True}
                old = runtime.original_memory.score(self.model, self.memory, observations, **options)
                new = runtime.score(self.model, self.memory, self.projected, **options)
                self.assertNotEqual(old["score_source_sha256"], new["score_source_sha256"])
                for before, after in zip(old["rows"], new["rows"]):
                    for key in ("final_uncalibrated_distribution", "candidate_state", "applicable", "reasons"):
                        self.assertEqual(before[key], after[key])
                    self.assertEqual(after["J_memory_break_events"], [])
                    self.assertTrue(after["J_source_quality"]["eligible"])

    def test_original_decision_composition_keeps_J_diagnostics_and_exact_new_calibration_pin(self):
        import test_entity_decision_v4 as decision_fixture
        variant = "raw"
        pin = runtime.variant_sha256(self.model, self.memory, variant)
        calibration = decision_fixture.calibrated()
        labels = list(range(6)) * 4
        policy = decision_fixture.select(decision_fixture.rows(labels, prefix="P"), labels)
        options = {"public_contexts": [self.context] * len(self.projected.observations()),
                   "variant": variant, "calibration": calibration, "policy": policy, "allow_software_fixture": True}
        with self.assertRaisesRegex(ValueError, "calibration_of_exact_FINAL"):
            runtime.predict(self.projected, self.model, self.memory, **options)
        # These are explicit numerical SOFTWARE calibration/policy fixtures,
        # not a new calibration fit or evidence from the observed HTTP trace.
        calibration["model_sha256"] = pin
        policy["model_sha256"] = pin
        policy["calibration_sha256"] = runtime.sha(calibration)
        result = runtime.predict(self.projected, self.model, self.memory, **options)
        self.assertEqual(result["kind"], "frozen_entity_state_and_effect_predictions_v4j")
        self.assertTrue(result["predictions"])
        self.assertTrue(all("J_source_quality" in p and "J_memory_break_events" in p for p in result["predictions"]))
        self.assertFalse(result["formal_capture_authorized"])


if __name__ == "__main__":
    unittest.main()
