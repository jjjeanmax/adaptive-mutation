"""Focused checks of the reuse boundary; no service or trial is started."""
import hashlib
import json
import unittest
from pathlib import Path
from types import SimpleNamespace

try:
    from .adapters import check_archived_link_delivery, select_for_coordination
    from .vendor import select4
except ImportError:
    from adapters import check_archived_link_delivery, select_for_coordination
    from vendor import select4


class TrackingFacts(dict):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.reads = set()

    def get(self, name, default=None):
        self.reads.add(name)
        return super().get(name, default)


def projection(**updates):
    facts = TrackingFacts({
        "source_mode": "declared_component_fixture",
        "fixture_note": "Declared engineering input, not a phase-estimator observation.",
        "phase_set": ("q5",), "intervention_basis": True,
        "hypotheses": select4.FAMILIES["S_more"],
    })
    facts.update(updates.pop("facts", {}))
    p = SimpleNamespace(
        facts=facts,
        forecasts={"a0": (0, 10, 5, 0), "aE": (0, 12, 6, 1), "aS": (0, 14, 7, 1)},
        current={"a0": True, "aE": True, "aS": True},
        limits=(1, 100, 100, 4), now_ns=12345,
    )
    for key, value in updates.items():
        setattr(p, key, value)
    return p


class AdapterChecks(unittest.TestCase):
    def test_exact_vendored_bytes(self):
        root = Path(__file__).resolve().parent / "vendor"
        meta = json.loads((root / "PROVENANCE.json").read_bytes())
        raw = (root / "select4.py").read_bytes()
        self.assertEqual(len(raw), meta["bytes"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), meta["sha256"])
        self.assertEqual(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(), meta["git_blob_sha1"])

    def test_declared_fixture_preserves_select4_and_tracked_inputs(self):
        p = projection()
        result = select_for_coordination(p)
        original = select4.select_action(p.forecasts, p.limits, p.facts["hypotheses"], current=p.current)
        self.assertEqual({key: result[key] for key in original}, original)
        self.assertEqual(result["action"], "aS")
        self.assertEqual(result["G"], {"aE": "1/2", "aS": "3/4"})
        self.assertIsNone(result["distribution"])
        self.assertFalse(result["live_estimator_validation_claimed"])
        self.assertEqual(p.facts.reads, {
            "source_mode", "fixture_note", "phase_set", "intervention_basis",
            "source_contract_verified", "resource_mapping_verified", "hypotheses",
            "selector_scales", "selector_order",
        })

    def test_q0_unknown_and_malformed_sets_never_activate(self):
        for labels in (None, (), [], ("q0",), ("q0", "q5"), "q5", ("q6",), ("q5", "q5")):
            with self.subTest(labels=labels):
                result = select_for_coordination(projection(facts={"phase_set": labels}))
                self.assertEqual(result["action"], "a0")
                self.assertTrue(result["adapter_refusals"])
                self.assertIsNone(result["distribution"])

    def test_fixture_declaration_and_strict_basis_are_required(self):
        for facts in ({"fixture_note": ""}, {"intervention_basis": 1}, {"intervention_basis": False}, {"source_mode": "unrecognized"}):
            with self.subTest(facts=facts):
                self.assertEqual(select_for_coordination(projection(facts=facts))["action"], "a0")

    def test_observed_mode_does_not_infer_missing_contracts_or_hypotheses(self):
        result = select_for_coordination(projection(facts={"source_mode": "observed_phase_set"}))
        self.assertEqual(result["action"], "a0")
        self.assertIn("source_contract_unverified", result["adapter_refusals"])
        self.assertIn("resource_mapping_unverified", result["adapter_refusals"])
        result = select_for_coordination(projection(facts={"hypotheses": None}))
        self.assertEqual(result["action"], "a0")
        self.assertEqual(result["reason"], "invalid_input")

    def test_missing_baseline_blocks_but_known_exceedance_does_not(self):
        p = projection(current={"a0": False, "aE": True, "aS": True})
        self.assertEqual(select_for_coordination(p)["reason"], "baseline_missing")
        p = projection()
        p.forecasts["a0"] = (0, 150, 5, 0)
        result = select_for_coordination(p)
        self.assertEqual(result["baseline"], "violation")
        self.assertEqual(result["action"], "aS")

    def test_numeric_gate_precedes_coverage_preference(self):
        p = projection(limits=(1, 13, 100, 4))
        result = select_for_coordination(p)
        self.assertEqual(result["feasible"], ["aE"])
        self.assertEqual(result["action"], "aE")
        self.assertIsNone(result["G"]["aS"])

    def test_pareto_lexicographic_cost_and_fixed_order_are_preserved(self):
        p = projection(facts={"hypotheses": select4.FAMILIES["equal"]})
        self.assertEqual(select_for_coordination(p)["front"], ["aE"])
        p.forecasts.update(aE=(0, 30, 6, 1), aS=(0, 12, 10, 1))
        result = select_for_coordination(p)
        self.assertEqual(set(result["front"]), {"aE", "aS"})
        self.assertEqual(result["action"], "aS")
        p.forecasts.update(aE=(0, 20, 10, 1), aS=(0, 15, 10, 2))
        self.assertEqual(select_for_coordination(p)["action"], "aE")
        p.facts["selector_order"] = ("aS", "aE")
        self.assertEqual(select_for_coordination(p)["action"], "aS")

    def test_archive_never_claims_an_unobserved_live_contract(self):
        row = {"child": "opaque", "phases": ["q3"], "tick_ns": 10, "issued_ns": 11, "received_ns": 12}
        result = check_archived_link_delivery(row, expected_child="opaque", max_delivery_age_ns=3)
        self.assertEqual(result["action"], "a0")
        self.assertIn("archived_source_not_a_live_consumer_contract", result["reasons"])
        self.assertIn("resource_configuration_mapping_absent", result["reasons"])
        row["private_purpose"] = "private-reference"
        result = check_archived_link_delivery(row, expected_child="opaque", max_delivery_age_ns=1)
        self.assertIn("evaluation_truth_must_not_be_consumer_input", result["reasons"])
        self.assertIn("delivery_age_limit_exceeded", result["reasons"])


if __name__ == "__main__":
    unittest.main()
