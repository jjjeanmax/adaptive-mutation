"""Synthetic boundary and isolation tests. No external files required."""
import unittest
from measure import CALL, RESULT, USER, Event, History, evaluate


def ts(t):
    return f"2026-01-01T00:00:00.{t:03d}Z"


def record(index, events, tools=(), user="a", session="s", provider="one"):
    answers = [e for e in events if e.kind == RESULT]
    return dict(provider=provider, user=user, session_id=session, round_index=index, round_id=str(index),
                current_tool_result_count=len(answers),
                current_tool_result_chars=sum(e.size for e in answers),
                current_user_message_count=sum(e.kind == USER for e in events),
                timing_events=[dict(event_type=e.kind, timestamp=ts(e.time),
                                    tool_call_id=e.key, result_chars=e.size) for e in events],
                tools=[dict(tool_call_id=k, emitted_at=ts(s), result_at=ts(f), result_chars=n)
                       for k, s, f, n in tools])


A, B = Event(CALL, 1, "a", None), Event(CALL, 500, "b", None)
R = Event(RESULT, 20, "a", 7)
TOOL = ("a", 1, 20, 7)


class TestMeasurement(unittest.TestCase):
    def setUp(self):
        self.src = record(0, [A], [TOOL])
        self.dst = record(1, [B, R])

    def test_interleaving_and_tied_B(self):
        other = record(1, [R, B, Event(CALL, B.time, "c", None)])
        r = evaluate([other, self.src])
        self.assertEqual(r, evaluate([self.src, other]))
        self.assertEqual(r["counts"]["rounds_with_B"], 2)
        self.assertEqual(r["counts"]["simultaneous_first_calls"], 1)
        self.assertEqual(r["checks"]["verified"], 1)

    def test_incomplete_inputs_do_not_affect_decision(self):
        for e in [Event(RESULT, 500, "z", 1), Event(USER, 501, None, None)]:
            r = evaluate([self.src, record(1, [B, R, e])])
            self.assertEqual(r["decisions"]["current_0"]["audit"]["mixed_or_multiple"], 1)
            self.assertEqual(r["decisions"]["current_0"]["states"]["selected"], 1)

    def test_only_audit_uses_final_counters(self):
        self.dst["current_tool_result_chars"] += 1
        r = evaluate([self.src, self.dst])
        self.assertEqual(r["decisions"]["current_0"]["states"]["selected"], 1)
        self.assertEqual(r["checks"]["round_conflict"], 1)

    def test_no_future_uniqueness(self):
        again = record(2, [Event(CALL, 5, "a", None)])
        self.assertEqual(evaluate([again, self.src, self.dst])["checks"]["verified"], 1)

    def test_key_reuse(self):
        src = record(0, [A, A])
        self.assertEqual(evaluate([src, self.dst])["decisions"]["current_0"]["states"]["multiple_starts"], 1)
        src = record(0, [A, R])
        state = evaluate([src, self.dst])["decisions"]["current_0"]["states"]
        self.assertEqual(state["prior_result_with_same_key"], 1)

    def test_session_boundary(self):
        for other in [dict(session="x"), dict(user="x"), dict(provider="x")]:
            x = record(1, [R, B], **other)
            self.assertEqual(evaluate([self.src, x])["decisions"]["current_0"]["states"]["no_visible_start"], 1)

    def test_latest_assigns_previous_round(self):
        x = record(2, [Event(CALL, 600, "x", None)])
        d = evaluate([self.src, self.dst, x])["decisions"]
        self.assertEqual(d["latest_0"]["audit"]["other_round"], 1)
        self.assertEqual(d["current_0"]["states"]["no_result"], 2)

    def test_tied_responses(self):
        x = record(1, [R, R, B])
        d = evaluate([self.src, x])["decisions"]
        self.assertEqual(d["current_0"]["states"]["multiple_results"], 1)
        self.assertEqual(d["latest_0"]["states"]["latest_tie"], 1)

    def test_user_before_boundary(self):
        x = record(1, [R, B, Event(USER, 2, None, None)])
        self.assertEqual(evaluate([self.src, x])["decisions"]["current_0"]["states"]["user_input"], 1)

    def test_delayed_response_strict(self):
        history = History()
        history.remember(0, [A])
        for method in (history.choose, history.latest):
            self.assertEqual(method(1, [R], 270, 250)[0], "no_result")
            self.assertEqual(method(1, [R], 271, 250)[0], "selected")

    def test_duplicate_rows(self):
        r = evaluate([self.src, self.src, self.dst, self.dst])
        self.assertEqual(r["counts"]["all_extra_rows"], 2)
        self.assertEqual(r["checks"]["verified"], 1)
        conflict = record(1, [B, Event(RESULT, 21, "a", 7)])
        r = evaluate([self.src, self.dst, conflict])
        self.assertEqual(r["counts"]["event_conflict"], 1)
        self.assertEqual(r["decisions"]["current_0"]["states"]["multiple_results"], 1)

    def test_link_must_be_unique(self):
        for source in [record(0, [A], [TOOL, TOOL]), record(0, [A], [("a", 1, 20, 6)])]:
            r = evaluate([source, self.dst])
            self.assertEqual(r["checks"]["tool_link_unconfirmed"], 1)
            self.assertEqual(r["decisions"]["current_0"]["states"]["selected"], 1)

    def test_interleaved_timestamps(self):
        source = record(0, [A, Event(CALL, 501, "a", None)])
        self.assertEqual(evaluate([source, self.dst])["decisions"]["current_0"]["states"]["selected"], 1)
        source = record(0, [Event(CALL, 20, "a", None)])
        self.assertEqual(evaluate([source, self.dst])["decisions"]["current_0"]["states"]["start_not_strictly_earlier"], 1)

    def test_round_collision(self):
        with self.assertRaises(ValueError):
            evaluate([self.src, dict(self.src, round_id="other")])


if __name__ == "__main__":
    unittest.main()
