import unittest

import arena254 as arena


def ref(n, role="user", call=None):
    return {"node_id": "n" + str(n), "role": role, "tool_call_id": call}


def case(*refs, call="a"):
    return dict(session_id="test", node_id="n10", tool_call_id=call, evidence=list(refs))


class ArenaTest(unittest.TestCase):
    def test_numeric_strict_order(self):
        x = arena.flags(case(ref(9), ref(10)))
        self.assertTrue(x["smaller_user_without_larger"])
        self.assertTrue(x["same_node"])
        self.assertFalse(arena.flags(case(ref(10)))["smaller_user"])

    def test_both_user_sides(self):
        x = arena.flags(case(ref(9), ref(11)))
        self.assertTrue(x["smaller_user"])
        self.assertTrue(x["larger_user"])
        self.assertFalse(x["only_larger_user"])

    def test_user_not_inferred_from_assistant(self):
        self.assertTrue(arena.flags(case(ref(1, "assistant", "a")))["no_user"])
        x = arena.flags(case(ref(1, "assistant", "a"), ref(12)))
        self.assertTrue(x["only_larger_user"])

    def test_matched_result_counts_once(self):
        x = arena.summary([case(ref(1), ref(10, "tool", "a"), ref(10, "tool", "a"))])
        self.assertEqual(x["matched_tool_result"], 1)
        self.assertEqual(x["smaller_user_without_larger_or_matched_result"], 0)

    def test_turn_alone_does_not_match(self):
        x = arena.flags(case(ref(10, "tool", "b"), ref(10, "assistant", "a"),
                             ref(9, "tool", "a")))
        self.assertTrue(x["same_node_tool"])
        self.assertFalse(x["matched_tool_result"])
        self.assertFalse(arena.flags(case(ref(10, "tool"), call=None))["matched_tool_result"])

    def test_unusable_metadata(self):
        for row in [case(), case(ref("x")), case(ref(9, "other"))]:
            with self.assertRaises(ValueError):
                arena.flags(row)

    def test_projection_and_digest(self):
        self.assertEqual(set(arena.COLUMNS), {
            "signal", "session_id", "tool_call_id", "node_id", "evidence.list.element.node_id",
            "evidence.list.element.role", "evidence.list.element.tool_call_id",
        })
        with self.assertRaises(ValueError):
            arena.verify(bytes(arena.SIZE))


if __name__ == "__main__":
    unittest.main()
