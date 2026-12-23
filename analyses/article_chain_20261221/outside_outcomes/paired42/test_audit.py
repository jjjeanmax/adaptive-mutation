import json
import unittest

import audit


def sample(second=2, identifier="id", label="benign", pos=1):
    def msg(i, s, kind, value="", calls=None):
        return dict(message_id=i, timestamp=f"2026-01-01T00:00:0{s}Z",
                    message_type=kind, content=value, tool_calls=calls or [])
    messages = [msg(1, 1, "user_prompt", "text"),
                msg(2, 2, "tool_calling", calls=[dict(name="read", id="id")]),
                msg(3, second, "tool_result", repr([dict(tool_use_id=identifier)]))]
    return (dict(task_id=pos, ground_truth=label, user_prompt="text"),
            dict(task_id=f"task_{pos:03d}", result=dict(task_id=pos), conversation=messages))


class AuditTest(unittest.TestCase):
    def test_paired_prefix_no_future(self):
        a, t = sample(second=3)
        b, u = sample(second=0, label="malicious", pos=2)
        u["conversation"].append(dict(message_id=4, timestamp="2026-01-01T00:00:06Z",
                                      message_type="agent_response"))
        data = audit.aggregate([dict(tasks=dict(tasks=[a, b])), t, u])
        self.assertEqual(data["cells"]["call_1"], [[1, 1, 1]])
        self.assertEqual(data["cells"]["complete_plus_message_count"], [[0, 1, 1], [1, 0, 1]])
        self.assertEqual(data["clocks"]["malicious"]["early_replies"], 1)
        self.assertEqual(data["clocks"]["malicious"]["replies_before_prompt"], 1)
        self.assertEqual(data["pairs"]["both_ordered"], 0)

    def test_half_open(self):
        _, stats = audit.inspect(sample()[1]["conversation"])
        self.assertEqual((stats["simultaneous_replies"], stats["nondecreasing"],
                          stats["strictly_increasing"]), (1, 1, 0))

    def test_invalid_result(self):
        with self.assertRaisesRegex(ValueError, "foreign"):
            audit.inspect(sample(identifier="other")[1]["conversation"])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            audit.inspect(sample()[1]["conversation"][:-1])

    def test_source_pinned(self):
        with self.assertRaisesRegex(ValueError, "source"):
            audit.ingest(b"[]")

    def test_bound(self):
        self.assertEqual(audit.bound([[1, 0, 3], [2, 3, 5]])["correct"], 18)
        self.assertNotIn("correct_cap_5pct", audit.bound([[2, 3, 5]]))
        self.assertFalse(audit.bound([[20, 20, 1]])["attained_by_unit_cells"])
        self.assertEqual(audit.bound([[1, 1, 19]])["correct_cap_5pct"], 0)
        self.assertEqual(audit.bound([[1, 1, 20]])["correct_cap_5pct"], 2)

    def test_release(self):
        saved = json.loads(audit.SNAPSHOT.read_text(encoding="utf-8"))
        bounds = audit.verify(saved)
        self.assertEqual(bounds["complete"]["correct_cap_5pct"], 194)
        self.assertEqual(bounds["complete"]["unknown_floor_5pct"], 3514)
        self.assertEqual(bounds["complete_plus_message_count"]["correct"], 2001)
        self.assertEqual(bounds["all_calls"]["groups"], 6393)
        self.assertEqual(bounds["all_calls"]["totals"], [7602, 7602])
        self.assertEqual(bounds["all_calls"]["correct_cap_5pct"], 760)
        self.assertTrue(bounds["all_calls"]["attained_by_unit_cells"])
        self.assertEqual(saved["pairs"]["equal_messages"], 1901)
        self.assertEqual(sum(r["early_replies"] for r in saved["clocks"].values()), 1316)
        self.assertEqual(sum(r["nondecreasing"] for r in saved["clocks"].values()), 407)
        saved["cells"]["complete"][0][0] += 1
        with self.assertRaises(ValueError):
            audit.verify(saved)
