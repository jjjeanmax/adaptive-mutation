from dataclasses import replace
import unittest

from .task_trigger import Change, Prefix, Launch, Evidence, Basis, match
from .task_replay import TaskPhaseObserver
from .test_task_selection import KEY, POLICY, SOURCES, BAD, GOOD, SOURCE, FRAME, PHASES


FIRST = Change("a", "x", "y", "pr_merge", 2, 3)
NEXT = Change("b", "y", "z", "push", 4, 6)
BACK = Change("c", "z", "y", "force_push", 7, 8)
LAUNCH = Launch("project", "branch", "y", KEY, 10, 11)
HISTORY = Prefix("project", "branch", (FIRST, NEXT, BACK), 10, 12, True)
BASIS = Basis(KEY, "project", "branch", "c", "w0", 13)
INPUT = Evidence(replace(LAUNCH, token="c"), HISTORY, BASIS)
OBS = replace(FRAME, recorded_ns=11, available_ns=14)


def observer(*contexts):
    o = TaskPhaseObserver(KEY, SOURCES, require_trigger=True, selection_policy=POLICY)
    for i, context in enumerate(contexts):
        o.receive(f"w{i}", SOURCE, dict(source_id=SOURCE, kind=context, asof_ns=8,
                  binding=KEY[:5], task_id=KEY[-1]), 9)
    return o


class TriggerTests(unittest.TestCase):
    def test_return_and_delay(self):
        self.assertEqual(match(KEY, LAUNCH, HISTORY, 15).status, "ambiguous")
        old = match(KEY, replace(LAUNCH, token="a"), HISTORY, 15)
        self.assertEqual((old.mode, old.later_change_seen), ("pr_merge", True))
        current = match(KEY, INPUT.launch, HISTORY, 15)
        self.assertEqual((current.mode, current.later_change_seen), ("force_push", False))
        self.assertEqual(match(KEY, replace(LAUNCH, token="b"), HISTORY, 15).status, "missing")

    def test_broken_and_tied(self):
        for changes in [(FIRST, BACK), (FIRST, replace(NEXT, token="a")),
                        (FIRST, replace(NEXT, at=2)), (replace(FIRST, at=True),),
                        (replace(FIRST, received=13),), (replace(FIRST, mode="bad"),)]:
            self.assertEqual(match(KEY, LAUNCH, replace(HISTORY, changes=changes), 15).status,
                             "gap_or_conflict")
        tied = replace(HISTORY, changes=(replace(FIRST, at=10, received=11),))
        self.assertEqual(match(KEY, LAUNCH, tied, 15).status, "tied")

    def test_delivery_and_coverage(self):
        for prefix in [replace(HISTORY, complete=False), replace(HISTORY, ref="other"),
                       replace(HISTORY, project="other"), replace(HISTORY, received=15),
                       replace(HISTORY, through=9), replace(HISTORY, complete=1)]:
            self.assertEqual(match(KEY, LAUNCH, prefix, 15).status, "unsealed")
        self.assertEqual(match(KEY, LAUNCH, HISTORY, 11).status, "no_launch")
        self.assertEqual(match(KEY, replace(LAUNCH, binding=KEY[::-1]), HISTORY, 15).status,
                         "no_launch")

    def test_no_role_from_transition(self):
        for contexts in [(), (GOOD, BAD)]:
            r = observer(*contexts).decide(15, selection=OBS, trigger=INPUT)
            self.assertFalse(r["trigger_scoped"])
            self.assertEqual(r["phases"], ["q0", "q2"])
            self.assertFalse(r["automatic_defender_action_authorized"])
            self.assertIsNone(r["valid_until_ns"])

    def test_role_requires_exact_link(self):
        for witness, q in [(GOOD, "q0"), (BAD, "q2")]:
            o = observer(witness)
            r = o.decide(15, selection=OBS, trigger=INPUT)
            self.assertTrue(r["trigger_scoped"])
            self.assertEqual(r["phases"], [q])
            self.assertEqual(o.decide(16, trigger=INPUT)["phases"], list(PHASES))
            for basis in [None, replace(BASIS, token="a"), replace(BASIS, binding=KEY[::-1]),
                          replace(BASIS, witness_id="q"), replace(BASIS, received=15),
                          replace(BASIS, received=10), replace(BASIS, project="other"),
                          replace(BASIS, ref="other")]:
                r = observer(witness).decide(15, selection=OBS, trigger=replace(INPUT, basis=basis))
                self.assertFalse(r["trigger_scoped"])
                self.assertEqual(r["phases"], ["q0", "q2"])

    def test_reject_stale_mechanism_and_closed(self):
        r = observer().decide(15, trigger=INPUT, selection=FRAME)
        self.assertEqual(r["phases"], list(PHASES))
        r = observer(GOOD, "task_completion_recorded").decide(15, trigger=INPUT, selection=OBS)
        self.assertFalse(r["trigger_scoped"])
        self.assertEqual(r["phases"], list(PHASES))
        for evidence in [None, replace(INPUT, launch=LAUNCH), replace(INPUT, launch=None)]:
            r = observer(GOOD).decide(15, trigger=evidence, selection=OBS)
            self.assertEqual(r["phases"], list(PHASES))

    def test_explicit_mode(self):
        with self.assertRaises(ValueError):
            TaskPhaseObserver(KEY, SOURCES).decide(15, trigger=INPUT)
        with self.assertRaises(ValueError):
            TaskPhaseObserver(KEY, SOURCES, require_trigger=True, measured_work=True)

    def test_unobservable_last_change(self):
        partial = replace(HISTORY, changes=(FIRST,), complete=False)
        self.assertEqual(match(KEY, LAUNCH, partial, 15).status, "unsealed")
        # A dishonest completeness claim can silently revive a stale merge.
        wrong = match(KEY, LAUNCH, replace(partial, complete=True), 15)
        self.assertEqual(wrong.mode, "pr_merge")
        self.assertEqual(match(KEY, INPUT.launch, replace(partial, complete=True), 15).status,
                         "missing")
