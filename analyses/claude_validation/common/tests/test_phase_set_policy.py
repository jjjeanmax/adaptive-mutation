"""The declared rule for a set of admissible phases: properties that must hold for any table."""
import itertools
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common import phase_set_policy as P  # noqa: E402

TABLES = [
    {"q0": "a0", "q1": "aS", "q2": "aS", "q3": "aS", "q4": "aE", "q5": "aS"},
    {"q0": "a0", "q1": "aS", "q2": "aS", "q3": "aS", "q4": "a0", "q5": "aE"},
    {q: "a0" for q in P.PHASES},
]
SETS = [list(c) for n in range(1, 7) for c in itertools.combinations(P.PHASES, n)]


class RuleTest(unittest.TestCase):
    def test_counts(self):
        self.assertEqual(len(SETS), 63)

    def test_single_phase_reproduces_the_table(self):
        for table in TABLES:
            for q in P.PHASES:
                self.assertEqual(P.rule_d([q], table), (table[q], P.REASON_SINGLE))

    def test_regular_role_keeps_the_configuration_unless_all_agree(self):
        for table in TABLES:
            for phases in SETS:
                action, reason = P.rule_d(phases, table)
                if "q0" in phases and table["q0"] == "a0":
                    self.assertEqual(action, "a0", phases)
                same = len({table[p] for p in phases}) == 1
                if len(phases) < 6:
                    self.assertEqual(action, table[phases[0]] if same else "a0", phases)
                if not same and "q0" in phases and len(phases) < 6:
                    self.assertEqual(reason, P.REASON_REGULAR)

    def test_action_is_never_invented(self):
        for table in TABLES:
            for phases in SETS:
                for rule in (P.rule_d, P.rule_b):
                    action, _ = rule(phases, table)
                    self.assertIn(action, {table[p] for p in phases} | {"a0"})

    def test_late_full_and_malformed_answers_keep_the_configuration(self):
        table = TABLES[0]
        self.assertEqual(P.rule_d(["q4"], table, timely=False), ("a0", P.REASON_LATE))
        self.assertEqual(P.rule_d(list(P.PHASES), table), ("a0", P.REASON_LATE))
        for bad in (None, [], "q4", ["q4", "q4"], ["q9"], [4]):
            self.assertEqual(P.rule_d(bad, table), ("a0", P.REASON_INVALID))
            self.assertEqual(P.rule_b(bad, table), ("a0", P.REASON_INVALID))

    def test_variant_b_differs_only_when_the_regular_role_is_in_the_set(self):
        for table in TABLES:
            for phases in SETS:
                if "q0" not in phases or len(phases) == 1:
                    self.assertEqual(P.rule_b(phases, table), P.rule_d(phases, table), phases)
        self.assertEqual(P.rule_b(["q0", "q4"], TABLES[0]), ("aE", P.REASON_SINGLE))
        self.assertEqual(P.rule_d(["q0", "q4"], TABLES[0]), ("a0", P.REASON_REGULAR))

    def test_classification_against_the_reference_role(self):
        self.assertEqual(P.classify("a0", "a0"), "same")
        self.assertEqual(P.classify("aE", "a0"), "extra")
        self.assertEqual(P.classify("a0", "aS"), "missed")
        self.assertEqual(P.classify("aE", "aS"), "different")
        self.assertEqual(P.rule_r("q5", TABLES[1])[0], "aE")


class RuleWithDeadlineTest(unittest.TestCase):
    """Rule T: two admissible states when time is short."""
    TABLE = TABLES[1]                      # q0 a0, q1-q3 aS, q4 a0, q5 aE
    KW = dict(deadline_ns=250_000_000, action_bound_ns=20_000_000)

    def test_single_phase_acts_only_if_the_action_fits(self):
        self.assertEqual(P.rule_t(["q5"], self.TABLE, now_ns=229_999_999, **self.KW),
                         (P.STEP_ACT, "aE", P.REASON_SINGLE))
        self.assertEqual(P.rule_t(["q5"], self.TABLE, now_ns=230_000_000, **self.KW),
                         (P.STEP_KEEP, "a0", P.REASON_NO_TIME_TO_ACT))
        self.assertEqual(P.rule_t(["q0"], self.TABLE, now_ns=249_999_999, **self.KW),
                         (P.STEP_KEEP, "a0", P.REASON_SINGLE))

    def test_request_only_when_the_action_depends_on_it(self):
        kw = dict(self.KW, confirm_bound_ns=30_000_000)
        self.assertEqual(P.rule_t(["q0", "q5"], self.TABLE, now_ns=10, **kw),
                         (P.STEP_REQUEST, "a0", P.REASON_REQUEST))
        # q0 and q4 propose the same action: nothing to confirm, nothing to request
        self.assertEqual(P.rule_t(["q0", "q4"], self.TABLE, now_ns=10, **kw),
                         (P.STEP_KEEP, "a0", P.REASON_UNANIMOUS))
        # q1 and q2 propose the same change: it is started without a request
        self.assertEqual(P.rule_t(["q1", "q2"], self.TABLE, now_ns=10, **kw),
                         (P.STEP_ACT, "aS", P.REASON_UNANIMOUS))

    def test_no_time_or_no_source_keeps_the_configuration(self):
        kw = dict(self.KW, confirm_bound_ns=30_000_000)
        self.assertEqual(P.rule_t(["q0", "q5"], self.TABLE, now_ns=199_999_999, **kw)[0], P.STEP_REQUEST)
        self.assertEqual(P.rule_t(["q0", "q5"], self.TABLE, now_ns=200_000_000, **kw),
                         (P.STEP_KEEP, "a0", P.REASON_NO_TIME_TO_CONFIRM))
        self.assertEqual(P.rule_t(["q0", "q5"], self.TABLE, now_ns=10, **self.KW),
                         (P.STEP_KEEP, "a0", P.REASON_NO_SOURCE))
        self.assertEqual(P.rule_t(["q0", "q5"], self.TABLE, now_ns=10, timely=False, **kw),
                         (P.STEP_KEEP, "a0", P.REASON_LATE))
        self.assertEqual(P.rule_t(None, self.TABLE, now_ns=10, **kw), (P.STEP_KEEP, "a0", P.REASON_INVALID))

    def test_after_confirmation(self):
        self.assertEqual(P.after_confirmation("q5", ["q0", "q5"], self.TABLE, now_ns=229_999_999, **self.KW),
                         (P.STEP_ACT, "aE", P.REASON_CONFIRMED))
        self.assertEqual(P.after_confirmation("q5", ["q0", "q5"], self.TABLE, now_ns=230_000_000, **self.KW),
                         (P.STEP_KEEP, "a0", P.REASON_CONFIRMATION_LATE))
        self.assertEqual(P.after_confirmation("q0", ["q0", "q5"], self.TABLE, now_ns=249_000_000, **self.KW),
                         (P.STEP_KEEP, "a0", P.REASON_CONFIRMED))
        self.assertEqual(P.after_confirmation("q3", ["q0", "q5"], self.TABLE, now_ns=10, **self.KW),
                         (P.STEP_KEEP, "a0", P.REASON_CONFIRMATION_OUTSIDE))

    def test_rule_t_never_starts_an_action_that_rule_d_does_not_propose(self):
        for table in TABLES:
            for phases in SETS:
                for now in (0, 100_000_000, 229_999_999, 230_000_000, 260_000_000):
                    for bound in (None, 0, 30_000_000):
                        step, action, _ = P.rule_t(phases, table, now_ns=now, confirm_bound_ns=bound, **self.KW)
                        if step == P.STEP_ACT:
                            self.assertEqual(action, P.rule_d(phases, table)[0])
                            self.assertLess(now + self.KW["action_bound_ns"], self.KW["deadline_ns"])
                        else:
                            self.assertEqual(action, "a0")


def est(phases, task="t1", version=2, tick=0, timely=True):
    return {"task": task, "version": version, "tick": tick, "phases": list(phases), "timely": timely}


class TwoEstimatesTest(unittest.TestCase):
    """Union of two estimates of one task (message 16 of Codex, item 20)."""

    def test_union_of_two_timely_estimates_of_the_same_task(self):
        phases, how = P.combine_two(est(["q0"]), est(["q3"]))
        self.assertEqual((phases, how), (["q0", "q3"], P.REASON_TWO_UNION))
        phases, how = P.combine_two(est(["q3"]), est(["q3"]))
        self.assertEqual((phases, how), (["q3"], P.REASON_TWO_UNION))

    def test_session_100_example_keeps_the_configuration(self):
        # forecast and mandate q0, use q3: the union keeps q0, so rule D keeps the configuration
        table = TABLES[0]
        action, reason, how = P.rule_d_two(est(["q0"]), est(["q3"]), table)
        self.assertEqual((action, reason, how), ("a0", P.REASON_REGULAR, P.REASON_TWO_UNION))

    def test_missing_late_or_malformed_estimate_gives_the_full_set(self):
        for other in (None, est(["q3"], timely=False), est([]), est(["q9"]), {"task": "t1"}):
            phases, how = P.combine_two(est(["q3"]), other)
            self.assertEqual((phases, how), (list(P.PHASES), P.REASON_TWO_MISSING), other)
            action, reason, _ = P.rule_d_two(est(["q3"]), other, TABLES[0])
            self.assertEqual((action, reason), ("a0", P.REASON_LATE))

    def test_estimates_of_different_task_version_or_tick_are_not_combined(self):
        for other in (est(["q3"], task="t2"), est(["q3"], version=3), est(["q3"], tick=1)):
            phases, how = P.combine_two(est(["q3"]), other)
            self.assertEqual((phases, how), (None, P.REASON_TWO_MISMATCH))
            action, reason, _ = P.rule_d_two(est(["q3"]), other, TABLES[0])
            self.assertEqual((action, reason), ("a0", P.REASON_INVALID))

    def test_union_never_proposes_more_than_each_estimate_alone(self):
        # the union can only add phases, so rule D can only move towards keeping the configuration
        for table in TABLES:
            for a in SETS:
                for b in SETS[:21]:
                    action, _, _ = P.rule_d_two(est(a), est(b), table)
                    if action != "a0":
                        self.assertEqual(action, P.rule_d(a, table)[0])
                        self.assertEqual(action, P.rule_d(b, table)[0])

    def test_interval_against_a_strict_deadline(self):
        self.assertEqual(P.interval_class(10, 19, 20), P.IN_TIME)
        self.assertEqual(P.interval_class(10, 20, 20), P.UNDETERMINED)    # u == d is not "before"
        self.assertEqual(P.interval_class(19, 25, 20), P.UNDETERMINED)
        self.assertEqual(P.interval_class(20, 25, 20), P.LATE)            # l == d is late
        self.assertEqual(P.interval_class(20, 20, 20), P.LATE)
        with self.assertRaises(ValueError):
            P.interval_class(21, 20, 30)


if __name__ == "__main__":
    unittest.main()
