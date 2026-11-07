"""Draft-2 aliases over genuine source fixtures; no fit or live operation."""
import copy
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB / "deployment/corporate-services-v4"), str(Path(__file__).parent)]
import lab03_envelope_v4 as producer
import lab03_wire_view_v4 as wire
import test_lab03_envelope_v4 as source_fixture


class Lab03WireViewV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source_fixture.Lab03EnvelopeV4Tests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        source_fixture.Lab03EnvelopeV4Tests.tearDownClass()

    def setUp(self):
        self.f = source_fixture.Lab03EnvelopeV4Tests("runTest")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_aliases_preserve_checked_prediction_but_unknown_support_never_becomes_permission(self):
        produced = self.f.make()
        original = produced.record()["payload"]
        result = wire.produce_wire_view(produced, self.f.bundle).record()
        self.assertEqual(result["consumer_revision"], "3e4f8f88866ef13d1513ffffa858e2e877be493d")
        self.assertEqual(result["source_method_and_model_digest"], source_fixture.MODEL)
        self.assertEqual(result["calibration_and_policy_digest"], {
            "calibration": source_fixture.CAL, "policy": source_fixture.POLICY})
        self.assertEqual(result["prediction_binding"]["feature_id"], self.f.obs["feature_id"])
        self.assertEqual(result["prediction_binding"]["distribution"], original["state_distribution"])
        self.assertFalse(result["OOD_status"]["ood"])
        self.assertTrue(any(result["state_support_availability"]["source_effect_admissibility_per_state"]))
        self.assertEqual(result["state_support"], {"q" + str(q): False for q in range(6)})
        self.assertIsNone(result["state_support_availability"]["statistical_per_state_support"])
        self.assertFalse(result["source_support_mask"])
        self.assertFalse(result["operationally_admissible"])
        self.assertFalse(result["automatic_defender_action_authorized"])

    def test_null_times_and_retrospective_mode_survive_without_consumer_timestamps(self):
        produced = self.f.make()
        result = wire.produce_wire_view(produced, self.f.bundle).record()
        self.assertEqual(result["original_timing"], produced.record()["payload"]["original_timing"])
        for key in ("source_first_receipt_interval", "actual_admitted_at_interval", "actual_computed_at_interval"):
            self.assertIsNone(result["original_timing"][key])
        self.assertTrue(all(key not in result["original_timing"] for key in producer.CONSUMER_TIMES))
        self.assertEqual(result["inference_mode"], "retrospective_replay")
        self.assertFalse(result["live_inference_latency_measured"])

    def test_target_resolution_stays_exact_entity_bound_and_is_not_replaced_by_a_global_registry(self):
        resolver = self.f.resolver(["only-this-public-resource"])
        produced = self.f.make(target_resolver=resolver, expected_target_resolver_sha256=producer.sha(resolver))
        view = wire.produce_wire_view(produced, self.f.bundle)
        result = view.record()
        original_scope = produced.record()["payload"]["entity_and_target_scope"]
        self.assertEqual({k: result["entity_and_target_scope"][k] for k in original_scope}, original_scope)
        self.assertEqual(result["entity_and_target_scope"]["resources"], ["only-this-public-resource"])
        self.assertEqual(result["entity_and_target_scope"]["registry_version"], resolver["resolver_version"])
        self.assertEqual(result["entity_and_target_scope"]["source_epoch"], self.f.obs["identity"]["session_source_epoch"])
        self.assertEqual(result["target_resolution_binding"]["targets"], ["only-this-public-resource"])
        self.assertEqual(result["target_resolution_binding"]["server_session_id"], self.f.obs["identity"]["server_session_id"])
        self.assertEqual(result["target_resolution_binding"]["public_catalog_sha256"], resolver["public_catalog_sha256"])
        self.assertFalse(result["consumer_registry_compatibility"]["verified"])
        result["entity_and_target_scope"]["targets"].append("unrelated-resource")
        self.assertEqual(view.record()["entity_and_target_scope"]["targets"], ["only-this-public-resource"])
        self.assertEqual(view.record()["entity_and_target_scope"]["resources"], ["only-this-public-resource"])
        # The consumer must see [] rather than None/missing. Otherwise its
        # registered resource list would widen an unresolved producer scope.
        for targets in (None, []):
            empty_resolver = self.f.resolver(targets)
            unresolved = self.f.make(target_resolver=empty_resolver,
                expected_target_resolver_sha256=producer.sha(empty_resolver))
            scope = wire.produce_wire_view(unresolved, self.f.bundle).record()["entity_and_target_scope"]
            self.assertEqual(scope["resources"], [])
            self.assertIsNone(scope["targets"])
            self.assertEqual(scope["status"], "scope_unresolved")

    def test_arbitrary_dicts_or_changed_runtime_entity_distribution_or_digests_are_rejected(self):
        produced = self.f.make()
        with self.assertRaisesRegex(producer.EnvelopeError, "genuine_diagnostic_producer"):
            wire.produce_wire_view(produced.record(), self.f.bundle)
        for key, value in (("session_key", "other-session"), ("model_sha256", "e" * 64),
                           ("distribution", [1, 0, 0, 0, 0, 0])):
            changed = copy.deepcopy(self.f.bundle)
            changed["predictions"][0][key] = value
            with self.assertRaisesRegex(producer.EnvelopeError, "original_producer_checked_prediction_bundle"):
                wire.produce_wire_view(produced, changed)
        result = wire.produce_wire_view(produced, self.f.bundle)
        with self.assertRaises(AttributeError):
            result._raw = b"forged"

    def test_future_contract_metadata_keeps_scheduled_cutoff_separate_from_older_asof(self):
        # Explicit future-contract arithmetic fixture, NOT an asserted genuine
        # V3 projection: the frozen current scheduler enforces asof == cutoff.
        # The genuine end-to-end source fixture is exercised above unchanged.
        cutoff = self.f.window["scheduled_decision_epoch"]
        timing = copy.deepcopy(self.f.make().record()["payload"]["original_timing"])
        timing["state_asof_interval"] = [cutoff - 2, cutoff - 2]
        self.assertTrue(wire._scheduled_anchor_matches(self.f.row, timing))
        relabelled = copy.deepcopy(self.f.row)
        relabelled["original_scheduled_decision_epoch"] = cutoff - 2
        self.assertFalse(wire._scheduled_anchor_matches(relabelled, timing))


if __name__ == "__main__":
    unittest.main()
