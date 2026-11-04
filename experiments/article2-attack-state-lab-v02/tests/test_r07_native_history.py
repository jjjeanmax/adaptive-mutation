"""Causal native gate history, without model features or snapshot look-ahead."""
import copy
import tempfile
import unittest
from unittest.mock import patch

import numpy as np

from enterprise_context import NativeOutcomeHistory, assess_native_outcomes
import evaluator_runtime as runtime
from r07_features import vectorize_records
import test_r07_native_outcomes as fixtures
from test_r07_corporate_output import FixedStates
from test_r07_runtime_variants import all_tiers


class NativeHistoryTests(unittest.TestCase):
    def setUp(self):
        self.helper = fixtures.NativeOutcomeTests()
        self.profile = fixtures.profile()

    def q3(self):
        return [fixtures.fact("execution", "execution_context", time=.1),
                fixtures.fact("discovery", "discovery_action", time=1.2)]

    def q4(self):
        facts = fixtures.q4_facts()
        facts[-1]["occurred_epoch"] = fixtures.ORIGIN+1.3
        return facts

    def gate(self, row, state, snapshot, history=None, consumed=None):
        return assess_native_outcomes(row, state, self.profile, snapshot,
                                      consumed if consumed is not None else set(), history=history)

    def test_previous_received_execution_supports_fresh_q3_anchor(self):
        facts = self.q3()
        with tempfile.TemporaryDirectory() as directory:
            snapshot, _ = self.helper.snapshot(directory, facts)
            earlier, current = self.helper.window(facts[:1]), self.helper.window(facts[1:], 1)
            self.assertFalse(self.gate(current, 3, snapshot)["applicable"])
            history = NativeOutcomeHistory(self.profile, snapshot)
            # A non-q3 candidate must still contribute admitted execution.
            history.observe(earlier)
            self.assertFalse(self.gate(earlier, 1, snapshot, history)["required"])
            history.observe(current)
            output = self.gate(current, 3, snapshot, history)
            self.assertTrue(output["applicable"])
            self.assertEqual(len(output["evidence_refs"]), 2)

    def test_previous_received_connection_and_auth_support_q4(self):
        facts = self.q4()
        with tempfile.TemporaryDirectory() as directory:
            snapshot, _ = self.helper.snapshot(directory, facts)
            earlier, current = self.helper.window(facts[:-1]), self.helper.window(facts[-1:], 1)
            self.assertFalse(self.gate(current, 4, snapshot)["applicable"])
            history = NativeOutcomeHistory(self.profile, snapshot)
            history.observe(earlier)
            history.observe(current)
            self.assertEqual(len(self.gate(current, 4, snapshot, history)["evidence_refs"]), 3)

    def test_pinned_but_not_yet_received_fact_cannot_support_anchor(self):
        facts = self.q3()
        with tempfile.TemporaryDirectory() as directory:
            snapshot, _ = self.helper.snapshot(directory, facts)
            current = self.helper.window(facts[1:], 1)
            history = NativeOutcomeHistory(self.profile, snapshot)
            history.observe(current)
            # Its old occurred timestamp in the immutable snapshot is not receipt.
            self.assertIn("missing_native_execution_context", self.gate(current, 3, snapshot, history)["reasons"])
            delayed = self.helper.window(facts[:1], 2)
            delayed["events"][0]["received_s"] = 2.1
            history.observe(delayed)
            # Even an already loaded later receipt cannot be used retroactively.
            self.assertFalse(self.gate(current, 3, snapshot, history)["applicable"])

    def test_q4_cannot_borrow_future_received_connection(self):
        facts = self.q4()
        with tempfile.TemporaryDirectory() as directory:
            snapshot, _ = self.helper.snapshot(directory, facts)
            current = self.helper.window(facts[1:], 1)
            history = NativeOutcomeHistory(self.profile, snapshot)
            history.observe(current)
            self.assertIn("missing_native_remote_connection", self.gate(current, 4, snapshot, history)["reasons"])

    def test_history_never_replaces_current_anchor_or_replays_consumed_anchor(self):
        facts = self.q3()
        with tempfile.TemporaryDirectory() as directory:
            snapshot, _ = self.helper.snapshot(directory, facts)
            history = NativeOutcomeHistory(self.profile, snapshot)
            first = self.helper.window(facts)
            history.observe(first)
            consumed = set()
            self.assertTrue(self.gate(first, 3, snapshot, history, consumed)["applicable"])
            self.assertEqual(self.gate(first, 3, snapshot, history, consumed)["reasons"], ["replayed_native_outcome"])
            missing = self.helper.window([], 2)
            self.assertIn("missing_native_discovery_anchor", self.gate(missing, 3, snapshot, history)["reasons"])
            stale = copy.deepcopy(first)
            for event in stale["events"]:
                event["received_s"] += 31.
            self.assertIn("stale_native_outcome", self.gate(stale, 3, snapshot, history)["reasons"])

    def test_old_support_expires_even_when_current_anchor_is_fresh(self):
        facts = self.q3()
        with tempfile.TemporaryDirectory() as directory:
            snapshot, _ = self.helper.snapshot(directory, facts)
            history = NativeOutcomeHistory(self.profile, snapshot)
            history.observe(self.helper.window(facts[:1]))
            current = self.helper.window(facts[1:], 30)
            current["events"][0]["received_s"] = 30.5
            history.observe(current)
            self.assertIn("missing_native_execution_context", self.gate(current, 3, snapshot, history)["reasons"])

    def test_q3_history_requires_entity_asset_boot_process_and_session(self):
        changes = [{"asset_id": "INTERNAL", "sensor_id": "internal-native-endpoint"},
                   {"boot_id": "another-boot"}, {"process_ref": "another-process"},
                   {"process_ref": "another-process", "session_id": "another-session"}, {}]
        for change in changes:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                facts = self.q3()
                facts[0].update(change)
                snapshot, _ = self.helper.snapshot(directory, facts)
                earlier, current = self.helper.window(facts[:1]), self.helper.window(facts[1:], 1)
                if not change:
                    earlier["family_id"] = "another-entity"
                history = NativeOutcomeHistory(self.profile, snapshot)
                history.observe(earlier)
                history.observe(current)
                self.assertFalse(self.gate(current, 3, snapshot, history)["applicable"])

    def test_q4_cross_entity_history_requires_exact_native_join(self):
        for wrong_join in (False, True):
            with self.subTest(wrong_join=wrong_join), tempfile.TemporaryDirectory() as directory:
                facts = self.q4()
                if wrong_join:
                    facts[0]["connection_id"] = "different-connection"
                snapshot, _ = self.helper.snapshot(directory, facts)
                source, target = self.helper.window(facts[:1]), self.helper.window(facts[1:], 1)
                source["family_id"] = "source-native-session"
                target["family_id"] = "target-native-session"
                history = NativeOutcomeHistory(self.profile, snapshot)
                history.observe(source)
                history.observe(target)
                self.assertEqual(self.gate(target, 4, snapshot, history)["applicable"], not wrong_join)

    def test_q4_target_auth_requires_exact_boot_process_and_session(self):
        changes = [{"boot_id": "another-boot"}, {"process_ref": "another-process"},
                   {"process_ref": "another-process", "session_id": "another-session"}]
        for change in changes:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                facts = self.q4()
                facts[1].update(change)
                snapshot, _ = self.helper.snapshot(directory, facts)
                history = NativeOutcomeHistory(self.profile, snapshot)
                history.observe(self.helper.window(facts[:-1]))
                current = self.helper.window(facts[-1:], 1)
                history.observe(current)
                self.assertIn("missing_native_remote_authentication", self.gate(current, 4, snapshot, history)["reasons"])

    def test_unadmitted_or_forged_facts_cannot_enter_history(self):
        facts = self.q3()
        with tempfile.TemporaryDirectory() as directory:
            snapshot, _ = self.helper.snapshot(directory, facts)
            for change in ({"event_id": "unobserved-id", "native_record_id": "unobserved-record"},
                           {"process_ref": "forged-process"}, {"execution_unit": "ssh.service"}):
                with self.subTest(change=change):
                    forged = [{**facts[0], **change}]
                    history = NativeOutcomeHistory(self.profile, snapshot)
                    with self.assertRaisesRegex(ValueError, "native_admission"):
                        history.observe(self.helper.window(forged))

    def test_gate_history_does_not_change_feature_events_or_vectors(self):
        facts = self.q3()
        with tempfile.TemporaryDirectory() as directory:
            snapshot, _ = self.helper.snapshot(directory, facts)
            windows = [self.helper.window(facts[:1]), self.helper.window(facts[1:], 1)]
            before = copy.deepcopy(windows)
            features = [features for _, features in vectorize_records(copy.deepcopy(windows))]
            history = NativeOutcomeHistory(self.profile, snapshot)
            for row in windows:
                history.observe(row)
                self.gate(row, 3, snapshot, history)
            self.assertEqual(windows, before)
            self.assertEqual([features for _, features in vectorize_records(windows)], features)
            self.assertEqual(len(windows[1]["events"]), 1)

    def test_history_requires_receipt_order_and_has_no_cross_call_state(self):
        facts = self.q3()
        with tempfile.TemporaryDirectory() as directory:
            snapshot, _ = self.helper.snapshot(directory, facts)
            history = NativeOutcomeHistory(self.profile, snapshot)
            current = self.helper.window(facts[1:], 1)
            history.observe(current)
            with self.assertRaisesRegex(ValueError, "received-time order"):
                history.observe(self.helper.window(facts[:1]))
            fresh = NativeOutcomeHistory(self.profile, snapshot)
            fresh.observe(current)
            self.assertFalse(self.gate(current, 3, snapshot, fresh)["applicable"])

    def test_runtime_history_is_common_to_all_tiers_and_preserves_models_and_order(self):
        for state in (3, 4):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                facts = self.q3() if state == 3 else self.q4()
                snapshot, _ = self.helper.snapshot(directory, facts)
                if state == 3:
                    windows = [self.helper.window(facts[:1]), self.helper.window(facts[1:], 1)]
                    states, selected = [1, 3], 1
                else:
                    source = self.helper.window(facts[:1])
                    source["family_id"] = "z-source-native-session"
                    auth = self.helper.window(facts[1:2])
                    current = self.helper.window(facts[-1:], 1)
                    auth["family_id"] = current["family_id"] = "a-target-native-session"
                    windows = [source, auth, current]
                    # The feature/output order differs from causal receipt order.
                    states, selected = [1, 4, 1], 1
                for tier in ("P1", "P2", "P3"):
                    with self.subTest(tier=tier):
                        models = all_tiers()
                        model = models["state_models"][tier] = FixedStates(states)
                        with patch.object(model, "predict_proba", wraps=model.predict_proba) as predict:
                            baseline = runtime.evaluate_windows(copy.deepcopy(windows), models, variant=tier,
                                                                enterprise_profile={})
                            baseline_x = predict.call_args.args[0].copy()
                            output = runtime.evaluate_windows(copy.deepcopy(windows), models, variant=tier,
                                                              enterprise_profile=self.profile, native_evidence=snapshot)
                            np.testing.assert_array_equal(predict.call_args.args[0], baseline_x)
                        self.assertEqual(output["results"][selected]["predicted_state"], state)
                        self.assertEqual(len(output["results"][selected]["native_outcomes"]["evidence_refs"]), state-1)
                        self.assertEqual([(r["family_id"], r["window_index"]) for r in output["results"]],
                                         [(r["family_id"], r["window_index"]) for r in baseline["results"]])
                        self.assertEqual([r["state_distribution"] for r in output["results"]],
                                         [r["state_distribution"] for r in baseline["results"]])

    def test_runtime_later_receipt_never_supports_earlier_q3_or_q4(self):
        for state in (3, 4):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                facts = self.q3() if state == 3 else self.q4()
                snapshot, _ = self.helper.snapshot(directory, facts)
                delayed = self.helper.window(facts[:1], 3)
                delayed["events"][0]["received_s"] = 3.1
                current = self.helper.window(facts[1:], 1)
                for tier in ("P1", "P2", "P3"):
                    models = all_tiers()
                    models["state_models"][tier] = FixedStates([state, 1])
                    output = runtime.evaluate_windows([copy.deepcopy(delayed), copy.deepcopy(current)], models,
                        variant=tier, enterprise_profile=self.profile, native_evidence=snapshot)
                    first = output["results"][0]
                    self.assertIsNone(first["predicted_state"])
                    self.assertIn("missing_native_execution_context" if state == 3 else "missing_native_remote_connection",
                                  first["native_outcomes"]["reasons"])

    def test_native_missing_or_invalid_receipt_refuses_before_any_tier_features(self):
        facts = self.q3()
        with tempfile.TemporaryDirectory() as directory:
            snapshot, _ = self.helper.snapshot(directory, facts)
            for receipt in (None, float("nan"), float("inf"), -1., .05, True, "not-a-number"):
                for tier in ("P1", "P2", "P3"):
                    with self.subTest(receipt=receipt, tier=tier):
                        row = self.helper.window(facts)
                        if receipt is None:
                            row["events"][0].pop("received_s")
                        else:
                            row["events"][0]["received_s"] = receipt
                        with patch.object(runtime, "vectorize_records") as vectorize:
                            with self.assertRaisesRegex(ValueError, "native received_s"):
                                runtime.evaluate_windows([row], all_tiers(), variant=tier,
                                    enterprise_profile=self.profile, native_evidence=snapshot)
                            vectorize.assert_not_called()


if __name__ == "__main__":
    unittest.main()
