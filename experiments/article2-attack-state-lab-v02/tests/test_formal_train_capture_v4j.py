"""New J formal kinds and partial-gap guards on original SOFTWARE roots."""
import copy
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB / "deployment/eve-ng-operator"), str(Path(__file__).parent)]
import formal_train_capture_v4j as J
import test_formal_train_capture_v4 as original_fixture


class FormalTRAINJTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        original_fixture.FormalTRAINCaptureTests.setUpClass()
        cls.original = original_fixture.FormalTRAINCaptureTests("runTest")

    def manifest(self):
        return J.build_train_manifest(self.original.cohort, component_recipe=self.original.recipe,
            plan_raw_sha256="a" * 64, recipe_raw_sha256="b" * 64, source_amendment_raw_sha256="c" * 64)

    def success(self, slot):
        value = self.original.success(slot)
        value["value"].update(status=J.PASS_ROW, acquisition_order="source_first_no_HTTP_process_before_genuine_API_READY",
            actual_source_first_owner_launch_budget={"kind": "actual_source_first_API_READY_to_original_HTTP_owner_launch_budget",
                "original_source_clock_not_restarted": True, "elapsed_seconds": 1., "actual_remaining_seconds": 70.}, native_J_actual_quality={
            "queries_per_asset": 21, "capsules_per_asset": 22, "actual_terminal_slot20_captured": True,
            "source_profile": copy.deepcopy(J.PROFILE), "per_row_prefix_quality_required_before_TRAIN_selection": True,
            "quality": {"opportunity_accounting_complete": True, "not_attempted_after_HARD_HOLD": 0,
                "dispatched_active_opportunities": 20, "skipped_active_opportunities": 1, "missing_is_not_q0": True}})
        return value

    def collect(self, dispatch):
        return J.collect_original_component(self.manifest()["components"][0], policy=self.original.policy(),
            initial_source_chain={"API": {"path": "software-API", "sha256_raw": "a" * 64},
                "native": {"path": "software-native", "sha256_raw": "b" * 64}},
            monotonic=lambda: 0., current_boot=lambda: "software-boot", dispatch_row=dispatch)

    def test_new_J_manifest_uses_identical_original36_154_actors_actions_and_UUIDs(self):
        old, new = self.original.manifest(), self.manifest()
        self.assertNotEqual(old["kind"], new["kind"])
        self.assertEqual(old["components"], new["components"])
        self.assertEqual(len(new["components"]), 36)
        self.assertEqual(new["native_acquisitions"], 154)
        self.assertFalse(new["actual_capture_performed"])
        with self.assertRaises(ValueError):
            J.validate_train_manifest(old, cohort=self.original.cohort,
                component_recipe=self.original.recipe, plan_raw_sha256="a" * 64)

    def test_actual_dense21_caps22_gap_is_valid_but_one_component_stays_one(self):
        result = self.collect(lambda slot, chain: self.success(slot))
        self.assertEqual(result["status"], J.PASS_COMPONENT)
        self.assertEqual(len(result["reported_rows_including_HOLD"]), 5)
        self.assertEqual(result["independent_original_components"], 1)
        self.assertFalse(result["phase_labels_approved"])

    def test_I_status_terminal_PARTIAL_fake_counts_and_missing_quality_stop_before_next_row(self):
        mutations = [lambda v: v.update(status=original_fixture.capture.PASS_ROW),
            lambda v: v.update(acquisition_order="old_HTTP_owner_before_source"),
            lambda v: v["actual_source_first_owner_launch_budget"].update(elapsed_seconds=5.01),
            lambda v: v.pop("native_J_actual_quality"),
            lambda v: v["native_J_actual_quality"].update(actual_terminal_slot20_captured=False),
            lambda v: v["native_J_actual_quality"].update(queries_per_asset=True),
            lambda v: v["native_J_actual_quality"].update(capsules_per_asset=22.),
            lambda v: v["native_J_actual_quality"]["quality"].update(skipped_active_opportunities=0)]
        for mutation in mutations:
            calls = []
            def dispatch(slot, chain):
                calls.append(slot); value = self.success(slot); mutation(value["value"]); return value
            with self.subTest(mutation=mutation):
                result = self.collect(dispatch)
                self.assertEqual(result["status"], "HOLD")
                self.assertEqual(len(calls), 1)
                self.assertEqual(result["independent_original_components"], 0)

    def test_I_capacity_review_cannot_authorize_J_and_watchdog_minima_unchanged(self):
        policy = self.original.policy()
        review = {"kind": "ROOT_actual_joint_F_J_TRAIN_execution_capacity_review_v1",
            "status": "ROOT_REVIEWED_capacity_not_accuracy", "selected_policy": policy,
            "full_API_F_each_native_subcapture": True, "maximum_actual_joint_row_elapsed_seconds": 80.}
        J.validate_execution_policy(policy, review, maximum_component_rows=5)
        with self.assertRaises(ValueError):
            J.validate_execution_policy(policy, {**review, "kind": "ROOT_actual_joint_F_I_TRAIN_execution_capacity_review_v1"}, maximum_component_rows=5)
        with self.assertRaises(ValueError):
            J.validate_execution_policy({**policy, "component_cleanup_reserve_seconds": 119},
                {**review, "selected_policy": {**policy, "component_cleanup_reserve_seconds": 119}}, maximum_component_rows=5)


if __name__ == "__main__":
    unittest.main()
