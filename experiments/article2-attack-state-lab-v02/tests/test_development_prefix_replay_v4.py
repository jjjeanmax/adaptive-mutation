"""Signed software sources; unchanged factories, no VM, labels or fitting."""
from dataclasses import replace
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB / "deployment/eve-ng-operator"), str(Path(__file__).parent)]
import development_prefix_replay_v4 as builder
import test_api_development_collection_v4e as API_fixture
import test_native_development_collection_v4e as native_fixture
import entity_runtime_v4 as runtime
import train_normal_reference_v4 as reference


class PrefixReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        API_fixture.APIConcurrentCollectionTests.setUpClass()
        native_fixture.NativeCollectionV4eTests.setUpClass()
        cls.a = API_fixture.APIConcurrentCollectionTests("runTest")
        cls.a.setUp()
        cls.api_outcome = cls.a.run_capture()
        o = cls.api_outcome
        cls.api_pins = dict(expected_artifact_inventory_sha256=o.artifact_inventory_sha256,
            expected_admission_inventory_sha256=o.admission_inventory_sha256,
            expected_profile_sha256=o.profile_sha256, expected_policy_sha256=builder.sha(cls.a.policy))
        cls.api = builder.build_prefix_reservation(o.directory, family="api", verification_pins=cls.api_pins)
        cls.n = native_fixture.NativeCollectionV4eTests("runTest")
        cls.n.setUp()
        cls.native_outcome = cls.n.collect()
        o = cls.native_outcome
        if o.status == "HOLD":
            raise AssertionError((o.directory / "result.json").read_text())
        cls.native_pins = dict(expected_artifact_inventory_sha256=o.artifact_inventory_sha256,
            expected_admission_inventory_sha256=o.admission_inventory_sha256,
            expected_native_profile_sha256=o.native_profile_sha256,
            expected_transport_profile_sha256=o.transport_profile_sha256,
            expected_policy_sha256=builder.sha(cls.n.raw))
        with patch.object(native_fixture.collection, "_providers", return_value=native_fixture.engine):
            cls.native = builder.build_prefix_reservation(o.directory, family="native_delegated",
                                                         verification_pins=cls.native_pins)

    @classmethod
    def tearDownClass(cls):
        cls.n.doCleanups()
        cls.a.doCleanups()
        native_fixture.NativeCollectionV4eTests.tearDownClass()
        API_fixture.APIConcurrentCollectionTests.tearDownClass()

    def changed(self, original, mutate):
        value = json.loads(original.reservation_raw)
        blobs = dict(original.blobs)
        mutate(value, blobs)
        # Repin only the derived recipe, so tests reach genuine provider checks
        # rather than merely failing an outer recipe SHA comparison.
        for checkpoint in value["sources"][0]["checkpoints"]:
            files = {name: blobs[blob] for name, blob in checkpoint["series_files"].items()}
            pairs = [(p["asset_id"], blobs[p["clock_blob"]], blobs[p["receipt_blob"]])
                     for p in checkpoint["clock_pairs"]]
            checkpoint["input_inventory_sha256"] = builder.replay._input_inventory(
                files, pairs, value["sources"][0]["family"])
        used = {value["sources"][0]["profile_blob"]}
        for checkpoint in value["sources"][0]["checkpoints"]:
            used.update(checkpoint["series_files"].values())
            for pair in checkpoint["clock_pairs"]:
                used.update((pair["clock_blob"], pair["receipt_blob"]))
        blobs = {k: v for k, v in blobs.items() if k in used}
        value["blobs"] = {k: builder.sha(v) for k, v in blobs.items()}
        raw = builder.replay.canonical(value)
        return replace(original, reservation_raw=raw, reservation_sha256=builder.sha(raw), blobs=blobs)

    def test_original_API_prefixes_emit_genuine_nonempty_V4_observations_without_future_batch(self):
        result = self.api.run()
        logical = result.authorized_record()["logical_result"]
        self.assertEqual(logical["refusals"], [])
        self.assertEqual(len(logical["callbacks"]), 40)
        self.assertEqual(logical["callbacks"][0]["admitted_count"], 0)
        self.assertEqual(sum(c["admitted_count"] for c in logical["callbacks"]), 1)
        final_complete = self.api.full_batch.authorized_record()["complete_epoch"]
        self.assertLess(logical["admissions"][0]["admitted_at_epoch"], final_complete)
        projected = runtime.project(result, API_full_source_pairs=[(self.api.full_batch, self.api.original_API_journal)])
        self.assertTrue(projected.observations())
        self.assertTrue(all(type(v) is reference.ReferenceObservationV4 for v in projected.observations()))
        self.assertTrue(all(v.record()["numeric_features"]["event_count"] > 0 for v in projected.observations()))
        self.assertFalse(projected.record()["live_decision_latency_measured"])

    def test_native_E_has_12_honest_prefixes_with_per_query_source_clocks_and_nonempty_windows(self):
        result = self.native.run()
        logical = result.authorized_record()["logical_result"]
        self.assertEqual(logical["refusals"], [])
        self.assertEqual(len(logical["callbacks"]), 12)
        self.assertTrue(result.admissions())
        self.assertTrue(runtime.project(result).observations())
        self.assertLess(min(a.authorized_record()["admitted_at_epoch"] for a in result.admissions()),
                        self.native.full_batch.authorized_record()["complete_epoch"])
        for view in self.native.provenance["prefixes"]:
            q = view["original_entry_count"] // 2
            self.assertEqual(view["source_clock_pairs_by_asset"], {"DMZ": q + 1, "INTERNAL": q + 1})

    def test_future_even_unused_clock_cannot_be_supplied_to_early_callback(self):
        def future(value, _):
            checkpoints = value["sources"][0]["checkpoints"]
            checkpoints[0]["clock_pairs"][-1] = copy.deepcopy(checkpoints[-1]["clock_pairs"][-1])
        logical = self.changed(self.api, future).run().authorized_record()["logical_result"]
        first = logical["callbacks"][0]
        self.assertEqual(first["status"], "refused")
        self.assertEqual(first["error"]["reason"], "future_acquisition_in_counterfactual_callback")
        self.assertFalse(logical["admissions"])

    def test_dropped_or_reordered_original_prefix_is_rejected_by_real_factory(self):
        for reorder in (False, True):
            def damage(value, blobs):
                checkpoint = value["sources"][0]["checkpoints"][2]
                name = checkpoint["series_files"]["acquisition-series.json"]
                manifest = json.loads(blobs[name])
                if reorder:
                    manifest["entries"][0], manifest["entries"][1] = manifest["entries"][1], manifest["entries"][0]
                else:
                    dropped = manifest["entries"].pop(1)
                    for n in (dropped["capture"], dropped["receipt"], "entry-00002.json"):
                        checkpoint["series_files"].pop(n)
                blobs[name] = builder.replay.canonical(manifest) + b"\n"
            with self.subTest(reorder=reorder):
                logical = self.changed(self.api, damage).run().authorized_record()["logical_result"]
                self.assertEqual(logical["callbacks"][2]["status"], "refused")
                self.assertTrue(any(r["stage"] == "source_callback" for r in logical["refusals"]))

    def test_full_outer_pin_and_family_are_required_before_any_prefix_recipe(self):
        with self.assertRaises(ValueError):
            builder.build_prefix_reservation(self.api_outcome.directory, family="native_delegated",
                                             verification_pins=self.api_pins)
        bad = dict(self.api_pins, expected_artifact_inventory_sha256="0" * 64)
        with self.assertRaises(ValueError):
            builder.build_prefix_reservation(self.api_outcome.directory, family="api", verification_pins=bad)
        with self.assertRaises(ValueError):
            builder.build_prefix_reservation(self.api_outcome.directory, family="unknown", verification_pins=self.api_pins)

    def test_profiles_runs_and_original_blobs_are_unchanged_shared_once(self):
        a, n = json.loads(self.api.reservation_raw), json.loads(self.native.reservation_raw)
        self.assertNotEqual(a["run"]["run_id"], n["run"]["run_id"])
        for prepared in (self.api, self.native):
            r = json.loads(prepared.reservation_raw)
            source = r["sources"][0]
            first = source["checkpoints"][0]
            last = source["checkpoints"][-1]
            self.assertEqual(first["series_files"]["capture-00001.json"], last["series_files"]["capture-00001.json"])
            self.assertEqual(first["series_files"]["profile.json"], source["profile_blob"])
            self.assertEqual(builder.sha(prepared.blobs[source["profile_blob"]]),
                             prepared.provenance["original_profile_raw_sha256"])
            self.assertTrue(prepared.provenance["derived_manifest_is_not_claimed_as_original_collector_file"])
            self.assertFalse(prepared.provenance["final_batch_backdated_or_used_as_early_callback"])
            self.assertEqual(len([k for k in prepared.blobs if k == "original/capture-00001.json"]), 1)


if __name__ == "__main__":
    unittest.main()
