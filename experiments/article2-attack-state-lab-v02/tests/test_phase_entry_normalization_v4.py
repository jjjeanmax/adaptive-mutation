"""Oracle metadata software fixtures, not real actors, sources or labels."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

COHORT = Path(__file__).resolve().parents[1]/"deployment/corporate-cohort-v4"
sys.path.insert(0, str(COHORT))
import phase_entry_normalization_v4 as norm


def pair(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return raw, hashlib.sha256(raw).hexdigest()


ENTITY = {"source_asset": "INTERNAL", "source_boot_id": "11111111-1111-4111-8111-111111111111",
          "source_producer_id": "22222222-2222-4222-8222-222222222222", "actual_server_session_id": "1"*64,
          "target_scope": "INTERNAL", "reference_clock_id": "software-oracle-clock"}
BASE = {"schema_version": 4, "kind": "independent_actual_outcome_oracle_receipt_v4",
        "component_id": "33333333-3333-4333-8333-333333333333", "actor_id": "44444444-4444-4444-8444-444444444444",
        "actual_outcome": "complete", "reviewed_role": "progression", "received_epoch": 50.,
        "source_receipt_sha256": "a"*64, "clock_receipt_sha256": "b"*64, "role_review_sha256": "c"*64,
        "linkage_receipt_sha256": "d"*64, "seeded_foothold_receipt_sha256": "e"*64,
        "complete_session_roster_receipt_sha256": "f"*64}
CRITERIA = {"q0": "independently_reviewed_complete_benign_session", "q3": "seeded_foothold_and_DMZ_discovery_completed",
            "q4": "authenticated_child_and_target_execution_completed", "q5": "same_child_bounded_fixture_read_completed"}


def receipt(state, bracket, *, entity=None):
    return pair({**BASE, "entity": dict(ENTITY if entity is None else entity), "criterion": CRITERIA[state],
                 "reviewed_role": "benign" if state == "q0" else "progression", "occurrence_bracket": bracket})


def end(entity=None, bracket=None):
    return pair({"kind": "independent_exact_entity_end_or_horizon_v4", "entity": dict(ENTITY if entity is None else entity),
                 "reason": "declared_observation_horizon", "occurrence_bracket": bracket or [30., 30.],
                 "basis_receipt_sha256": "a"*64, "clock_receipt_sha256": "b"*64})


def run(rows, ends=None, *, omit=()):
    endings = [end()] if ends is None else ends
    approved = frozenset({*(x*64 for x in "abcdef"), *(p[1] for p in rows+endings)}-set(omit))
    return norm.normalize_phase_entries(rows, end_receipts=endings, independently_reviewed_receipt_hashes=approved,
                                        expected_candidate_inventory_sha256=norm.candidate_inventory_sha256(rows))


class PhaseEntryTests(unittest.TestCase):
    def test_repeated_phase_is_continuity_not_a_new_uncertain_boundary(self):
        rows = [receipt("q4", [1., 2.]), receipt("q4", [10., 12.])]
        g = run(rows)["entities"][0]
        self.assertEqual(len(g["entries"]), 1)
        self.assertEqual(g["entries"][0]["entry_bracket"], [1., 2.])
        self.assertEqual(g["continuity_receipt_sha256"], [rows[1][1]])
        self.assertEqual(norm.project_normalized_tick(g, decision_bracket=[10.5, 11.5])["state"], "q4")

    def test_collection_attainment_survives_later_inventory_on_same_child(self):
        rows = [receipt("q4", [1., 2.]), receipt("q5", [10., 12.]), receipt("q4", [14., 15.])]
        g = run(rows)["entities"][0]
        self.assertEqual([r["state"] for r in g["entries"]], ["q4", "q5"])
        self.assertEqual(g["lower_phase_operation_after_attainment_receipt_sha256"], [rows[2][1]])
        self.assertEqual(norm.project_normalized_tick(g, decision_bracket=[16., 17.])["state"], "q5")

    def test_real_transition_uncertainty_and_exact_end_stay_unknown(self):
        g = run([receipt("q4", [1., 2.]), receipt("q5", [10., 12.])])["entities"][0]
        self.assertEqual(norm.project_normalized_tick(g, decision_bracket=[9., 11.])["state"], "unknown")
        self.assertEqual(norm.project_normalized_tick(g, decision_bracket=[30., 30.])["state"], "unknown")

    def test_zero_width_transition_instant_belongs_to_new_phase(self):
        g = run([receipt("q4", [1., 1.]), receipt("q5", [10., 10.])])["entities"][0]
        self.assertEqual(norm.project_normalized_tick(g, decision_bracket=[10., 10.])["state"], "q5")

    def test_parent_and_child_are_separate_even_with_same_actor(self):
        parent = {**ENTITY, "source_asset": "DMZ", "target_scope": "DMZ", "actual_server_session_id": "2"*64}
        report = run([receipt("q3", [1., 2.], entity=parent), receipt("q4", [3., 4.])], [end(parent), end()])
        self.assertEqual(len(report["entities"]), 2)
        self.assertEqual({g["entity"]["source_asset"]: g["entries"][0]["state"] for g in report["entities"]}, {"DMZ": "q3", "INTERNAL": "q4"})

    def test_new_sid_and_producer_do_not_inherit_q5(self):
        other = {**ENTITY, "source_producer_id": "55555555-5555-4555-8555-555555555555", "actual_server_session_id": "3"*64}
        report = run([receipt("q5", [1., 2.]), receipt("q4", [3., 4.], entity=other)], [end(), end(other)])
        self.assertEqual(sorted(g["entries"][0]["state"] for g in report["entities"]), ["q4", "q5"])

    def test_unreviewed_candidate_or_end_cannot_mint_known_truth(self):
        row = receipt("q4", [1., 2.])
        self.assertEqual(run([row], omit=[row[1]])["entities"][0]["status"], "unknown")
        g = run([row], omit=[end()[1]])["entities"][0]
        self.assertEqual(norm.project_normalized_tick(g, decision_bracket=[4., 5.])["state"], "unknown")
        self.assertEqual(run([row], [])["entities"][0]["status"], "unknown")

    def test_unreviewed_higher_candidate_cannot_leave_false_exact_lower_phase(self):
        a, b = receipt("q4", [1., 2.]), receipt("q5", [10., 12.])
        g = run([a, b], omit=[b[1]])["entities"][0]
        self.assertEqual(norm.project_normalized_tick(g, decision_bracket=[16., 17.])["state"], "unknown")
        self.assertEqual(g["entries"], [])
        self.assertEqual(g["pending_phase_change_review"][0]["oracle_receipt_sha256"], b[1])

    def test_reviewed_incomplete_outcome_is_not_proof_of_no_transition(self):
        a = receipt("q4", [1., 2.]); b = json.loads(receipt("q5", [10., 12.])[0]); b["actual_outcome"] = "partial"
        g = run([a, pair(b)])["entities"][0]
        self.assertEqual(norm.project_normalized_tick(g, decision_bracket=[16., 17.])["state"], "unknown")

    def test_omitting_higher_candidate_after_external_inventory_freeze_is_refused(self):
        a, b = receipt("q4", [1., 2.]), receipt("q5", [10., 12.])
        with self.assertRaisesRegex(ValueError, "candidate_inventory_changed"):
            norm.normalize_phase_entries([a], end_receipts=[end()], independently_reviewed_receipt_hashes=frozenset(),
                                         expected_candidate_inventory_sha256=norm.candidate_inventory_sha256([a, b]))

    def test_mixed_roles_on_exact_scope_do_not_erase_benign_truth(self):
        g = run([receipt("q0", [1., 2.]), receipt("q4", [3., 4.])])["entities"][0]
        self.assertEqual(g["status"], "unknown")
        self.assertIn("mixed_benign_progression", g["reason"])

    def test_same_real_entity_cannot_be_renamed_into_components(self):
        a = receipt("q4", [1., 2.]);b = json.loads(a[0]);b["actor_id"] = "66666666-6666-4666-8666-666666666666";b["occurrence_bracket"] = [3., 4.]
        with self.assertRaisesRegex(ValueError, "renamed_into_actors"):
            run([a, pair(b)])


if __name__ == "__main__":
    unittest.main()
