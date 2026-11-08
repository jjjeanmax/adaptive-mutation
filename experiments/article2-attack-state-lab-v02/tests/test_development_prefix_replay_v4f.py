"""Signed API-F fixtures -> genuine replay -> sealed ReferenceObservationV4."""
from dataclasses import replace
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB/"deployment/eve-ng-operator"), str(Path(__file__).parent)]
import development_prefix_replay_v4f as builder
import test_api_development_collection_v4f as fixture
import train_normal_reference_v4 as reference


class SparseFeatureReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.DeferredCollectionTests.setUpClass()
        cls.cases = []
        for slow in ({4}, {4,42}):
            f = fixture.DeferredCollectionTests("runTest"); f.setUp()
            try:
                outcome = f.run_capture(slow_queries=slow)
                recipe = builder.build_prefix_reservation(outcome.directory, verification_pins=f.pins)
                result = recipe.run()
                projected = recipe.project(result)
                cls.cases.append((f, recipe, result, projected))
            except BaseException:
                f.doCleanups()
                raise

    @classmethod
    def tearDownClass(cls):
        for f, *_ in cls.cases: f.doCleanups()
        fixture.DeferredCollectionTests.tearDownClass()

    def changed(self, recipe, mutate):
        value, blobs = json.loads(recipe.reservation_raw), dict(recipe.blobs)
        mutate(value, blobs)
        used = {value["sources"][0]["profile_blob"]}
        for checkpoint in value["sources"][0]["checkpoints"]:
            files = {name:blobs[blob] for name,blob in checkpoint["series_files"].items()}
            pairs = [(p["asset_id"],blobs[p["clock_blob"]],blobs[p["receipt_blob"]])
                     for p in checkpoint["clock_pairs"]]
            checkpoint["input_inventory_sha256"] = builder.replay._input_inventory(files,pairs,"api")
            used.update(checkpoint["series_files"].values())
            for p in checkpoint["clock_pairs"]: used.update((p["clock_blob"],p["receipt_blob"]))
        blobs = {k:v for k,v in blobs.items() if k in used}
        value["blobs"] = {k:builder.sha(v) for k,v in blobs.items()}
        raw = builder.replay.canonical(value)
        return replace(recipe,reservation_raw=raw,reservation_sha256=builder.sha(raw),blobs=blobs)

    def test_slow_clock_is_pending_then_actual_typed_features_arrive_only_after_good_proof(self):
        f, recipe, result, projected = self.cases[0]
        logical = result.authorized_record()["logical_result"]
        callbacks = logical["callbacks"]
        self.assertEqual(len(callbacks),40)
        self.assertEqual(logical["refusals"],[])
        self.assertEqual(callbacks[1]["status"],"pending")
        self.assertEqual(callbacks[1]["error"]["reason"],"api_prefix_lacks_acquired_covering_clock_capsule")
        self.assertEqual(callbacks[2]["status"],"verified")
        self.assertEqual(callbacks[1]["admitted_count"],0)
        self.assertEqual(callbacks[2]["admitted_count"],1)
        self.assertEqual(len(logical["admissions"]),1)
        admitted = logical["admissions"][0]
        original = json.loads((f.outcome.directory/"poll-001/receipt.json").read_bytes())
        late_clock = json.loads((f.outcome.directory/"clock-INTERNAL/clock-receipt-002.json").read_bytes())
        self.assertEqual(admitted["raw_receipt_epoch"],original["reference_received_epoch"])
        self.assertEqual(admitted["proof_complete_epoch"],late_clock["reference_received_epoch"])
        self.assertGreaterEqual(admitted["admitted_at_epoch"],admitted["proof_complete_epoch"])
        self.assertLess(admitted["admitted_at_epoch"],recipe.verified_identity_batch.authorized_record()["complete_epoch"])
        observations = projected.observations()
        self.assertTrue(observations)
        self.assertTrue(all(type(v) is reference.ReferenceObservationV4 for v in observations))
        windows = {w.as_record()["window_id"]:w.as_record() for w in result.windows()}
        self.assertTrue(all(windows[o.record()["source_window_id"]]["scheduled_decision_epoch"] >
                            admitted["proof_complete_epoch"] for o in observations))
        self.assertTrue(all(o.record()["numeric_features"]["event_count"] > 0 for o in observations))
        self.assertFalse(projected.record()["live_decision_latency_measured"])

    def test_terminal_uncovered_raw_remains_pending_without_reducing40_opportunities(self):
        f, recipe, result, projected = self.cases[1]
        self.assertEqual(f.outcome.status,"HOLD")
        p = recipe.provenance
        self.assertEqual(p["planned_source_poll_opportunities"],40)
        self.assertEqual(p["identity_enumeration_verified_original_entry_count"],39)
        self.assertEqual(p["uncovered_final_raw_polls_not_removed_or_attributed_to_verified_identity_roster"],1)
        self.assertFalse(p["all40_source_polls_independently_admitted"])
        logical = result.authorized_record()["logical_result"]
        self.assertEqual(len(logical["callbacks"]),40)
        self.assertGreaterEqual(len(logical["registered_ticks"]),40)
        self.assertEqual(logical["callbacks"][-1]["status"],"pending")
        self.assertEqual(logical["refusals"],[])
        final = json.loads(recipe.reservation_raw)["sources"][0]["checkpoints"][-1]
        self.assertIn("capture-00040.json",final["series_files"])
        self.assertEqual(len(json.loads(recipe.blobs[final["series_files"]["acquisition-series.json"]])["entries"]),40)
        self.assertTrue(projected.observations())

    def test_no_future_even_unused_capsule_can_complete_earlier_callback(self):
        _, recipe, *_ = self.cases[0]
        def mutate(value, blobs):
            checkpoints = value["sources"][0]["checkpoints"]
            checkpoints[1]["clock_pairs"].append(copy.deepcopy(checkpoints[2]["clock_pairs"][-1]))
        altered = self.changed(recipe,mutate)
        logical = altered.run().authorized_record()["logical_result"]
        self.assertEqual(logical["callbacks"][1]["status"],"refused")
        self.assertEqual(logical["callbacks"][1]["error"]["reason"],"future_acquisition_in_counterfactual_callback")
        self.assertEqual(logical["admissions"],[])

    def test_root_outer_pin_and_original_poll_denominator_are_mandatory(self):
        f, _, *_ = self.cases[0]
        with self.assertRaises(ValueError):
            builder.build_prefix_reservation(f.outcome.directory,
                verification_pins=dict(f.pins,expected_artifact_inventory_sha256="0"*64))
        with self.assertRaisesRegex(ValueError,"all40_opportunities"):
            builder.build_prefix_reservation(f.outcome.directory,verification_pins=f.pins,tick_count=39)

    def test_original_blobs_are_shared_unchanged_and_bad_clock_never_enters_recipe(self):
        f, recipe, *_ = self.cases[0]
        value = json.loads(recipe.reservation_raw)
        checkpoints = value["sources"][0]["checkpoints"]
        self.assertEqual(checkpoints[0]["series_files"]["capture-00001.json"],
                         checkpoints[-1]["series_files"]["capture-00001.json"])
        self.assertEqual(recipe.blobs["original/capture-00002.json"],
                         (f.outcome.directory/"poll-001/capture.json").read_bytes())
        self.assertFalse(any("reply-004" in name or "deferred-004" in name for name in recipe.blobs))
        self.assertEqual(recipe.provenance["deferred_query_ids"],[4])
        first_manifest = recipe.blobs[checkpoints[0]["series_files"]["acquisition-series.json"]]
        self.assertNotEqual(first_manifest,(f.outcome.directory/"series/acquisition-series.json").read_bytes())
        self.assertTrue(recipe.provenance["only_unsigned_manifests_derived"])
        self.assertFalse(recipe.provenance["final_batch_backdated_or_used_as_early_callback"])

    def test_old_fixed_k_plus_one_builder_and_API_E_are_unchanged(self):
        for name,digest in {
            "development_prefix_replay_v4.py":"38952e7aff1b3c48e0598307ce7d4511bdbd869cb587ca2f7e569df9690618f6",
            "api_development_collection_v4e.py":"e3e42dfeb41294935bae7ccbc334f95b44de8f679279f4b2246ba3a5f3de8017"
        }.items():
            self.assertEqual(hashlib.sha256((LAB/"deployment/eve-ng-operator"/name).read_bytes()).hexdigest(),digest)


if __name__ == "__main__": unittest.main()
