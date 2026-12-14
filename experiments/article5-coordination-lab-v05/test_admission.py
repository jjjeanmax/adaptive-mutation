"""Focused checks of the defensive coordinator's state-transition contract.

No network service or physical attack is started.  The selector used here is the
unchanged Article 4 selector through the declared-fixture adapter.
"""

from __future__ import annotations

from dataclasses import replace
import threading
import unittest

try:
    from .admission import (ActionSpec, BudgetWindow, Coordinator, Forecast,
                            Requirement, ServiceLimits, TimeWindow, _digest)
    from .adapters import select_for_coordination, SELECTOR_SHA256
except ImportError:
    from admission import (ActionSpec, BudgetWindow, Coordinator, Forecast,
                           Requirement, ServiceLimits, TimeWindow, _digest)
    from adapters import select_for_coordination, SELECTOR_SHA256


class Clock:
    def __init__(self, value=100):
        self.value = value

    def __call__(self):
        return self.value


def fixture(*, requires_task=True, clock=None, action_e_window=TimeWindow(),
            selector=select_for_coordination, hypotheses=None):
    clock = clock or Clock()
    requirements = ((Requirement("task.t1.open", True),) if requires_task else ())
    actions = (
        ActionSpec("aE", "config.endpoint", requirements=requirements,
                   time_window=action_e_window),
        ActionSpec("aS", "config.binding", requirements=requirements),
    )
    facts = {
        "context": "declared-profile-v1",
        "model.digest": "declared-engineering-fixture-not-estimator-validation",
        "intervention_basis": True,
        "source_mode": "declared_component_fixture",
        "fixture_note": "Benign coordinator mechanism check with declared inputs",
        "phase_set": ("q3",),
        "task.t1.open": True,
        "config.endpoint": 1,
        "config.binding": 1,
        "hypotheses": hypotheses or (("S", "S", "ES", "E"), ("S", "ES")),
        "forecast.a0": Forecast((0, 20, 10, 0), "f1", True, "declared-profile-v1"),
        "forecast.aE": Forecast((1, 10, 5, ".01"), "f1", True, "declared-profile-v1"),
        "forecast.aS": Forecast((1, 10, 5, ".01"), "f1", True, "declared-profile-v1"),
    }
    coordinator = Coordinator(
        facts=facts, actions=actions, selector=selector,
        budget=BudgetWindow("window1", 100, ".99"),
        limits=ServiceLimits(100, 50, 1), selector_id=SELECTOR_SHA256,
        clock_ns=clock)
    return coordinator, clock


class AdmissionTests(unittest.TestCase):
    def test_selected_pointer_applies_but_postcondition_is_separate(self):
        coordinator, _ = fixture()
        prepared = coordinator.prepare("positive")
        self.assertEqual(prepared.selected_action, "aS")
        self.assertEqual(coordinator.read_fact("config.binding"), 1)
        receipt = coordinator.commit(prepared.ticket)
        self.assertEqual(receipt.status, "applied_pending_observation")
        self.assertEqual(coordinator.read_fact("config.binding"), 2)
        self.assertEqual(coordinator.read_fact("@busy"), "positive")
        self.assertEqual(coordinator.read_fact("@budget").errors, 0)
        self.assertEqual(receipt.budget_before, receipt.budget_after)
        observed = coordinator.observe_postcondition(
            "positive", True, evidence={"old_binding": 409, "new_binding": 200})
        self.assertEqual(observed.status, "confirmed")
        self.assertIsNone(coordinator.read_fact("@busy"))

    def test_completion_invalidates_only_a_required_task(self):
        for required in (True, False):
            with self.subTest(required=required):
                coordinator, _ = fixture(requires_task=required)
                ticket = coordinator.prepare("completion").ticket
                coordinator.complete_task("task.t1.open")
                receipt = coordinator.commit(ticket)
                if required:
                    self.assertEqual(receipt.status, "rejected")
                    self.assertIn("task.t1.open", receipt.changed_versions)
                    self.assertEqual(coordinator.read_fact("config.binding"), 1)
                else:
                    self.assertEqual(receipt.status, "applied_pending_observation")

    def test_control_uses_same_prepare_but_omits_final_completion_check(self):
        coordinator, _ = fixture()
        ticket = coordinator.prepare("control").ticket
        coordinator.complete_task("task.t1.open")
        receipt = coordinator._legacy_commit_for_control(ticket)
        self.assertTrue(receipt.control_only)
        self.assertEqual(receipt.status, "applied_pending_observation")

    def test_time_change_of_unselected_rival_is_detected(self):
        coordinator, clock = fixture(action_e_window=TimeWindow(not_before_ns=110),
                                     hypotheses=(("E", "E", "ES", "S"), ("E", "ES")))
        ticket = coordinator.prepare("rival").ticket
        self.assertEqual(ticket.action, "aS")
        before = dict(coordinator.fact_versions())
        clock.value = 120
        receipt = coordinator.commit(ticket)
        self.assertEqual(before, dict(coordinator.fact_versions()))
        self.assertEqual(receipt.status, "rejected")
        self.assertIn("time_conditions_changed", receipt.reasons)
        self.assertEqual(coordinator.read_fact("config.binding"), 1)

    def test_expiry_during_selector_is_not_hidden_by_lock(self):
        clock = Clock()
        delayed = [False]

        def selector(inp):
            result = select_for_coordination(inp)
            if delayed[0]:
                clock.value = 170
            return result

        coordinator, _ = fixture(clock=clock, selector=selector)
        ticket = coordinator.prepare("deadline", ttl_ns=60).ticket
        delayed[0] = True
        clock.value = 140
        receipt = coordinator.commit(ticket)
        self.assertEqual(receipt.status, "rejected")
        self.assertIn("time_conditions_changed_during_validation", receipt.reasons)

    def test_baseline_numeric_violation_does_not_mean_missing_baseline(self):
        coordinator, _ = fixture()
        baseline = coordinator.read_fact("forecast.a0")
        coordinator.set_fact("forecast.a0", replace(baseline, upper=(0, 200, 10, 0)))
        prepared = coordinator.prepare("baseline-over-limit")
        self.assertEqual(prepared.baseline_status, "violation")
        self.assertIsNotNone(prepared.ticket)
        coordinator.remove_fact("forecast.a0")
        held = coordinator.prepare("baseline-unknown")
        self.assertEqual(held.status, "hold")
        self.assertEqual(held.baseline_status, "unknown")

    def test_q0_and_unknown_inputs_hold_in_both_protocols(self):
        for phases in (None, (), ("q0", "q3"), ("unknown",), (1,)):
            with self.subTest(phases=phases):
                coordinator, _ = fixture()
                coordinator.set_fact("phase_set", phases)
                prepared = coordinator.prepare("held")
                self.assertEqual(prepared.status, "hold")
                self.assertIsNone(prepared.ticket)

    def test_unknown_required_fact_is_not_true_and_one_is_not_boolean_true(self):
        for value in (None, 1, "true"):
            with self.subTest(value=value):
                coordinator, _ = fixture()
                coordinator.set_fact("task.t1.open", value)
                self.assertEqual(coordinator.prepare("unknown").status, "hold")

    def test_nonfinite_numeric_inputs_are_rejected_before_publication(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    Forecast((value, 1, 1, 0), "f1", True, "context")
                with self.assertRaises(ValueError):
                    ServiceLimits(value, 50, 1)
                with self.assertRaises(ValueError):
                    BudgetWindow("window1", 100, value)
                coordinator, _ = fixture()
                versions = dict(coordinator.fact_versions())
                with self.assertRaises(ValueError):
                    coordinator.set_fact("metric", {"nested": value})
                self.assertEqual(dict(coordinator.fact_versions()), versions)

    def test_missing_or_malformed_current_context_holds(self):
        for context in (None, 42, ""):
            with self.subTest(context=context):
                coordinator, _ = fixture()
                coordinator.set_fact("context", context)
                held = coordinator.prepare("invalid-context")
                self.assertEqual(held.status, "hold")
                self.assertEqual(held.baseline_status, "unknown")
                self.assertEqual(coordinator.read_fact("config.binding"), 1)

    def test_forecast_epoch_prevents_reuse_of_old_ticket(self):
        coordinator, _ = fixture()
        ticket = coordinator.prepare("old-epoch").ticket
        forecast = coordinator.read_fact("forecast.aS")
        coordinator.set_fact("forecast.aS", replace(forecast, qualified=False))
        with self.assertRaises(ValueError):
            coordinator.set_fact("forecast.aS", forecast)
        coordinator.set_fact("forecast.aS", replace(forecast, epoch="f2"))
        rejected = coordinator.commit(ticket)
        self.assertEqual(rejected.status, "rejected")
        self.assertIn("forecast.aS", rejected.changed_versions)
        self.assertEqual(coordinator.prepare("new-epoch").status, "prepared")

    def test_revoked_epoch_survives_unknown_delete_and_later_epoch(self):
        for intervening in ("unknown", "delete", "new_epoch"):
            for batch in (False, True):
                with self.subTest(intervening=intervening, batch=batch):
                    coordinator, _ = fixture()
                    original = coordinator.read_fact("forecast.aS")
                    coordinator.set_fact("forecast.aS", replace(original, qualified=False))
                    if intervening == "unknown":
                        coordinator.set_fact("forecast.aS", None)
                    elif intervening == "delete":
                        coordinator.remove_fact("forecast.aS")
                    else:
                        coordinator.set_fact("forecast.aS", replace(original, epoch="f2"))
                    versions = dict(coordinator.fact_versions())
                    with self.assertRaisesRegex(ValueError, "new forecast epoch"):
                        if batch:
                            coordinator.set_facts({"config.binding": 9, "forecast.aS": original})
                        else:
                            coordinator.set_fact("forecast.aS", original)
                    self.assertEqual(dict(coordinator.fact_versions()), versions)
                    self.assertEqual(coordinator.read_fact("config.binding"), 1)
                    coordinator.set_fact("forecast.aS", replace(original, epoch="f3"))
                    self.assertEqual(coordinator.prepare("fresh").status, "prepared")

    def test_initially_revoked_epoch_cannot_be_readmitted_after_deletion(self):
        original, _ = fixture()
        facts = {key: value for key, value in original.snapshot().items() if not key.startswith("@")}
        forecast = facts["forecast.aS"]
        facts["forecast.aS"] = replace(forecast, qualified=False)
        coordinator = Coordinator(
            facts=facts, actions=(ActionSpec("aS", "config.binding"),),
            selector=select_for_coordination, budget=BudgetWindow("window1", 100, ".99"),
            limits=ServiceLimits(100, 50, 1), selector_id=SELECTOR_SHA256,
            clock_ns=Clock())
        coordinator.remove_fact("forecast.aS")
        with self.assertRaisesRegex(ValueError, "new forecast epoch"):
            coordinator.set_fact("forecast.aS", forecast)

    def test_time_boundary_diagnostic_starts_at_validation_not_preparation(self):
        coordinator, clock = fixture(action_e_window=TimeWindow(not_before_ns=110))
        ticket = coordinator.prepare("already-crossed").ticket
        clock.value = 120
        receipt = coordinator._legacy_commit_for_control(ticket)
        self.assertFalse(receipt.time_boundary_crossed_after_validation)

        class AdvancingClock:
            active = False
            calls = 0

            def __call__(self):
                if self.active:
                    self.calls += 1
                return 120 if self.calls >= 3 else 100

        advancing = AdvancingClock()
        coordinator, _ = fixture(clock=advancing, action_e_window=TimeWindow(not_before_ns=110))
        ticket = coordinator.prepare("crossed-after-validation").ticket
        advancing.active = True
        receipt = coordinator._legacy_commit_for_control(ticket)
        self.assertEqual(receipt.validated_ns, 100)
        self.assertEqual(receipt.applied_ns, 120)
        self.assertTrue(receipt.time_boundary_crossed_after_validation)

    def test_budget_is_observed_errors_not_sum_of_forecasts(self):
        coordinator, _ = fixture()
        ticket = coordinator.prepare("budget").ticket
        self.assertEqual(coordinator.read_fact("@budget").remaining, 1)
        coordinator.consume_errors()
        rejected = coordinator.commit(ticket)
        self.assertEqual(rejected.status, "rejected")
        self.assertIn("@budget", rejected.changed_versions)
        self.assertEqual(coordinator.read_fact("@budget").errors, 1)

    def test_negative_read_is_tracked_and_same_value_publication_changes_version(self):
        coordinator, _ = fixture()
        ticket = coordinator.prepare("default").ticket
        self.assertIn(("selector_scales", 0), ticket.read_versions)
        coordinator.set_fact("selector_scales", (1, 20, 10, 4))
        rejected = coordinator.commit(ticket)
        self.assertEqual(rejected.status, "rejected")
        self.assertIn("selector_scales", rejected.changed_versions)

    def test_repeated_id_is_idempotent_before_and_after_observation(self):
        coordinator, _ = fixture()
        ticket = coordinator.prepare("repeat").ticket
        first = coordinator.commit(ticket)
        second = coordinator.commit(ticket)
        self.assertTrue(second.idempotent_replay)
        self.assertEqual(first.new_config, second.new_config)
        self.assertEqual(coordinator.read_fact("config.binding"), 2)
        coordinator.observe_postcondition("repeat", True, evidence={"probe": "returned expected version"})
        third = coordinator.commit(ticket)
        self.assertEqual(third.status, "confirmed")
        self.assertTrue(third.idempotent_replay)
        self.assertEqual(coordinator.read_fact("config.binding"), 2)

    def test_different_payload_cannot_reuse_an_issued_id(self):
        coordinator, _ = fixture()
        ticket = coordinator.prepare("identity").ticket
        changed = replace(ticket, action="aE")
        changed = replace(changed, payload_digest=_digest(changed.unsigned_payload()))
        refused = coordinator.commit(changed)
        self.assertEqual(refused.status, "rejected")
        self.assertIsNone(coordinator.receipt("identity"))
        self.assertEqual(coordinator.commit(ticket).status, "applied_pending_observation")

    def test_correct_digest_does_not_authorize_an_unissued_decision_id(self):
        coordinator, _ = fixture()
        ticket = coordinator.prepare("issued").ticket
        unissued = replace(ticket, decision_id="never-issued")
        unissued = replace(unissued, payload_digest=_digest(unissued.unsigned_payload()))
        versions = dict(coordinator.fact_versions())
        refused = coordinator.commit(unissued)
        self.assertEqual(refused.status, "rejected")
        self.assertIn("ticket_not_issued_or_payload_conflict", refused.reasons)
        self.assertIsNone(coordinator.receipt("never-issued"))
        self.assertEqual(dict(coordinator.fact_versions()), versions)
        self.assertEqual(coordinator.read_fact("config.binding"), 1)
        self.assertEqual(coordinator.commit(ticket).status, "applied_pending_observation")

    def test_two_competing_tickets_cannot_claim_one_slot(self):
        coordinator, _ = fixture()
        tickets = [coordinator.prepare("one").ticket, coordinator.prepare("two").ticket]
        gate = threading.Barrier(3)
        receipts = []

        def run(ticket):
            gate.wait()
            receipts.append(coordinator.commit(ticket))

        workers = [threading.Thread(target=run, args=(ticket,)) for ticket in tickets]
        for worker in workers:
            worker.start()
        gate.wait()
        for worker in workers:
            worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
        self.assertEqual(sum(r.status == "applied_pending_observation" for r in receipts), 1)
        self.assertEqual(sum(r.status == "rejected" for r in receipts), 1)
        self.assertEqual(coordinator.read_fact("config.binding"), 2)

    def test_unknown_postcondition_retains_slot_until_explicit_reconciliation(self):
        coordinator, _ = fixture()
        ticket = coordinator.prepare("unknown-outcome").ticket
        coordinator.commit(ticket)
        unknown = coordinator.observe_postcondition("unknown-outcome", None,
                                                    evidence={"probe": "response unavailable"})
        self.assertEqual(unknown.status, "unknown")
        self.assertEqual(coordinator.read_fact("@busy"), "unknown-outcome")
        self.assertEqual(coordinator.commit(ticket).status, "unknown")
        self.assertEqual(coordinator.prepare("while-busy").status, "hold")
        coordinator.reconcile_scope("unknown-outcome", evidence={"inspection": "scope quiescent"})
        self.assertIsNone(coordinator.read_fact("@busy"))
        self.assertEqual(coordinator.prepare("after-reconciliation").status, "prepared")

    def test_nested_facts_are_immutable_to_callers(self):
        coordinator, _ = fixture()
        snapshot = coordinator.snapshot()
        with self.assertRaises(TypeError):
            snapshot["config.binding"] = 999
        self.assertIsInstance(snapshot["hypotheses"], tuple)
        self.assertIsInstance(snapshot["hypotheses"][0], tuple)


if __name__ == "__main__":
    unittest.main()
