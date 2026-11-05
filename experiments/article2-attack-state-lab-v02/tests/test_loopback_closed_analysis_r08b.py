"""Pure bookkeeping tests; no HTTP, model fitting or empirical accuracy claim."""
import unittest

import loopback_closed_analysis_r08b as closed


class ClosedRosterTests(unittest.TestCase):
    def test_response_and_real_rpc_owner_not_q0_or_future_role(self):
        run = {"clients": [{"actor": "legit", "actual_response_binding": {"request_id": "request"}}],
            "events": [{"source": "flow", "request_id": "request", "downstream_request_id": "child", "server_session_id": "after", "target_scope_id": "A", "event_id": "e1"},
                {"source": "http", "request_id": "child", "server_session_id": "child-sid", "target_scope_id": "peer", "event_id": "e2"},
                {"source": "http", "request_id": "unobserved-owner", "server_session_id": "unknown", "target_scope_id": "A", "event_id": "e3"}],
            "public_session_rotations": [{"request_id": "request", "target_scope_id": "A", "before_session_id": "before", "after_session_id": "after"}]}
        roster = closed.controlled_roster(run)
        self.assertEqual(roster[("child-sid", "peer")]["role"], "confirmed_benign")
        self.assertEqual(roster[("unknown", "A")]["role"], "unknown")
        self.assertEqual(roster[("before", "A")]["event_ids"], [])
        self.assertEqual(roster[("before", "A")]["role"], "confirmed_benign")

    def test_mixed_actual_owners_unknown_and_no_arbitrary_split(self):
        run = {"clients": [{"actor": role, "actual_response_binding": {"request_id": role}} for role in ("agent", "legit")],
            "events": [{"source": "http", "request_id": role, "server_session_id": "shared", "target_scope_id": "A", "event_id": role} for role in ("agent", "legit")]}
        self.assertEqual(closed.controlled_roster(run)[("shared", "A")]["role"], "unknown")

    def test_zero_observation_session_and_refusals_separate_from_false_active(self):
        roster = {("s", "A"): {"role": "confirmed_benign"}, ("zero", "A"): {"role": "confirmed_benign"},
                  ("unknown", "A"): {"role": "unknown"}}
        rows = [{"server_session_id": "s", "target_scope_id": "A", "window": i,
                 "methods": {"m": {"prediction": prediction}}} for i, prediction in enumerate((-1, 0, 2))]
        aggregate = {"m": {i: {"prediction": 1} for i in range(3)}}
        entity = closed.session_metrics(rows, roster, aggregate, "m", "prediction", "entity")
        self.assertEqual(entity["confirmed_benign_sessions"], 2)
        self.assertEqual(entity["benign_sessions_without_observations"], 1)
        self.assertEqual(entity["benign_sessions_any_refusal"], 1)
        self.assertEqual(entity["benign_sessions_any_active_label"], 1)
        self.assertEqual(entity["window_active_rate"], 1/3)
        self.assertIsNone(entity["operational_incident_fpr"])
        broadcast = closed.session_metrics(rows, roster, aggregate, "m", "prediction", "aggregate_broadcast")
        self.assertEqual(broadcast["benign_active_windows"], 3)
        self.assertEqual(broadcast["benign_refused_windows"], 0)

    def test_more_correct_q0_cannot_hide_worse_attack_phase_recognition(self):
        matrix = [[0]*7 for _ in range(6)];matrix[0][0] = 99;matrix[3][0] = 1
        result = closed.pooled_phase_metrics([{"confusion_6x7": matrix, "unknown_target": 2}])
        self.assertEqual(result["attack_state_known"], 1)
        self.assertEqual(result["attack_state_exact_accuracy"], 0)
        self.assertEqual(result["by_true_state"][3]["normal_labels"], 1)
        self.assertEqual(result["unknown_target"], 2)


if __name__ == "__main__":unittest.main()
