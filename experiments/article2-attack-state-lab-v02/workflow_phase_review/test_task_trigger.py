from dataclasses import replace
import unittest

from .task_trigger import Change, Prefix, Launch, Evidence, Basis, match
from .task_replay import TaskPhaseObserver
from .test_task_selection import KEY, POLICY, SOURCES, BAD, GOOD, SOURCE, FRAME, PHASES


FIRST = Change("a", "x", "y", "pr_merge", 2, 3)
NEXT = Change("b", "y", "z", "push", 4, 6)
BACK = Change("c", "z", "y", "force_push", 7, 8)
LAUNCH = Launch("project", "branch", "y", KEY, 10, 11, None, "wf", "2", 1)
HISTORY = Prefix("project", "branch", (FIRST, NEXT, BACK), 10, 12, True)
BASIS = Basis(KEY, "project", "branch", "c", "w0", 13, "wf", "2", 1)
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
                          replace(BASIS, ref="other"), replace(BASIS, run="other"),
                          replace(BASIS, workflow="other"), replace(BASIS, attempt=2)]:
                r = observer(witness).decide(15, selection=OBS, trigger=replace(INPUT, basis=basis))
                self.assertFalse(r["trigger_scoped"])
                self.assertEqual(r["phases"], ["q0", "q2"])

    def test_reject_stale_mechanism_and_closed(self):
        r = observer().decide(15, trigger=INPUT, selection=FRAME)
        self.assertEqual(r["phases"], list(PHASES))
        r = observer(GOOD, "task_completion_recorded").decide(15, trigger=INPUT, selection=OBS)
        self.assertFalse(r["trigger_scoped"])
        self.assertEqual(r["phases"], list(PHASES))
        for evidence in [None, replace(INPUT, launch=None)]:
            r = observer(GOOD).decide(15, trigger=evidence, selection=OBS)
            self.assertEqual(r["phases"], list(PHASES))

    def test_prior_path_cannot_be_reused_by_new_launch(self):
        from .test_task_choice_path import P, H, F
        frame = replace(F, recorded_ns=13, available_ns=14)
        path = replace(H, recorded_ns=11, available_ns=12)
        for item, expected in [(H, "unavailable"), (path, "compatible")]:
            o = TaskPhaseObserver(KEY, SOURCES, selection_policy=P, require_trigger=True)
            r = o.decide(15, selection=frame, choice_path=item, trigger=INPUT)
            self.assertEqual(r["path_status"], expected)
            self.assertIn("q0", r["path_phases"])

    def test_retry_or_unknown_attempt_without_dispatch(self):
        for attempt in (None, True, 2):
            bad = replace(INPUT, launch=replace(INPUT.launch, attempt=attempt))
            r = observer(GOOD).decide(15, selection=OBS, trigger=bad)
            self.assertEqual(r["trigger_status"], "no_launch")
            self.assertEqual(r["phases"], list(PHASES))

    def test_prepared_choice_application(self):
        from .task_choice_cells import Attempt, StagedChoice, Sample
        from .test_task_choice_cells import GRID, ARGS
        for group, n, unique, expected in [("2", 0, True, ["q2"]),
                                           ("1", 0, True, list(PHASES)),
                                           ("2", 1, True, list(PHASES)),
                                           ("2", 0, False, list(PHASES))]:
            actor = Attempt(group, KEY[-1], n, "worker")
            obs = observer(BAD)
            job = StagedChoice(actor, GRID, 4, 6, observer=obs)
            sample = Sample(actor, GRID, GRID.encode(1), 12)
            pred = job.observe_task(obs, actor, GRID, ARGS, sample, 15, unique=unique, trigger=INPUT)
            self.assertEqual(pred["phases"], expected)

    def test_explicit_mode(self):
        with self.assertRaises(ValueError):
            TaskPhaseObserver(KEY, SOURCES).decide(15, trigger=INPUT)
        with self.assertRaises(ValueError):
            TaskPhaseObserver(KEY, SOURCES, require_trigger=True, measured_work=True)

    def test_injective_dispatch(self):
        from .task_trigger import Dispatches
        now = replace(LAUNCH, workflow="wf", run="2", attempt=1)
        old = replace(now, run="1", binding=(*KEY[:5], "other"), at=3, received=5)
        dispatch = Dispatches((old,), 12, True)
        evidence = Evidence(now, HISTORY, BASIS, dispatch)
        result = observer(BAD).decide(15, selection=OBS, trigger=evidence)
        self.assertEqual((result["trigger_mode"], result["phases"]), ("force_push", ["q2"]))
        for wrong in [replace(old, run="2"), replace(old, workflow="other"),
                      replace(old, ref="other"), replace(old, binding=KEY),
                      replace(old, attempt=2), replace(old, attempt=True),
                      replace(old, received=13), replace(old, at=10, received=11),
                      replace(old, token="c"), replace(old, revision="unknown")]:
            check = replace(dispatch, previous=(wrong,))
            r = match(KEY, now, HISTORY, 15, check)
            self.assertEqual(r.status, "dispatch_conflict")
        for missing in [None, replace(dispatch, one_per_change=False),
                        replace(dispatch, previous=()), replace(dispatch, received=15)]:
            check = replace(evidence, dispatches=missing)
            result = observer(BAD).decide(15, selection=OBS, trigger=check)
            self.assertEqual(result["phases"], ["q0", "q2"])
            self.assertFalse(result["trigger_scoped"])

    def test_distinct_earlier_attempts_can_compete(self):
        from .task_trigger import Dispatches
        now = replace(LAUNCH, workflow="wf", run="3", attempt=1)
        old = replace(now, run="1", binding=(*KEY[:5], "other"), at=3, received=5)
        duplicate = replace(old, run="2", binding=(*KEY[:5], "earlier"))
        evidence = Dispatches((old, duplicate), 12, True)
        self.assertEqual(match(KEY, now, HISTORY, 15, evidence).status, "dispatch_conflict")
        # No ordering assumption for execution after dispatch.
        late = replace(old, at=9, received=10)
        d = Dispatches((late,), 12, True)
        self.assertEqual(match(KEY, now, HISTORY, 15, d).status, "ambiguous")
        d = replace(d, previous=(replace(late, token="c"),))
        self.assertEqual(match(KEY, now, HISTORY, 15, d).mode, "pr_merge")

    def test_fixed_complete_graph(self):
        from .task_trigger import possible_last
        f = frozenset
        self.assertEqual(possible_last((f((1, 2)), f((1, 2)), f((1, 2, 3)))), f((3,)))
        self.assertEqual(possible_last((f((1,)), f((1,)), f((1, 2)))), f())
        for wrong in [(), (f((False,)),), (f((4096,)),), (f((-1,)),), ({1},)]:
            with self.assertRaises(ValueError):
                possible_last(wrong)

    def test_unobservable_last_change(self):
        partial = replace(HISTORY, changes=(FIRST,), complete=False)
        self.assertEqual(match(KEY, LAUNCH, partial, 15).status, "unsealed")
        # A dishonest completeness claim can silently revive a stale merge.
        wrong = match(KEY, LAUNCH, replace(partial, complete=True), 15)
        self.assertEqual(wrong.mode, "pr_merge")
        self.assertEqual(match(KEY, INPUT.launch, replace(partial, complete=True), 15).status,
                         "missing")
