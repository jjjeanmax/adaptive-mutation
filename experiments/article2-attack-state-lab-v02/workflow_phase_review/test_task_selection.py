"""Synthetic tests for the pre-action local comparison."""
from dataclasses import replace
import unittest

from .task_replay import TaskPhaseObserver
from .task_selection import Comparison, SelectionPolicy, winners, independent, PHASES

KEY=("client","sid","epoch","scope","clock","assignment")
SOURCE="scope-register"
BAD="incident_exclusive_task"
GOOD="benign_exclusive_task"
SOURCES={SOURCE:dict(kinds=[BAD,GOOD,"task_completion_recorded"],max_age_ns=100)}
POLICY=SelectionPolicy("chooser",30,frozenset((9,6,8)),frozenset((7,)))
FRAME=Comparison(KEY,"chooser","tmp",2,4,((-1,-1),(-1,0)),((9,6),(8,7)),-2,1)


def create(context=(),policy=POLICY):
    obs=TaskPhaseObserver(KEY,SOURCES,selection_policy=policy)
    for i,kind in enumerate(context):
        obs.receive("a"+str(i),SOURCE,dict(source_id=SOURCE,kind=kind,asof_ns=0,
                    binding=KEY[:5],task_id=KEY[-1]),1)
    return obs


class SelectionTests(unittest.TestCase):
    def test_integer_ties(self):
        self.assertEqual(independent(FRAME.lines,-2,1),(0,1))
        self.assertEqual(winners(FRAME.lines,-2,1),(1,))
        self.assertEqual(winners(((0,0),(0,0)),0,0),(0,))
        self.assertEqual(winners(((0,0),(1,0)),0,1),(0,1))
        self.assertEqual(winners(((2,-1),(-2,1),(0,0)),0,1),(0,1))
        self.assertEqual(winners(((-1,0),(1,0)),0,0),(0,))

    def test_membership_is_not_selection(self):
        for context,expected in [((),["q0","q2"]),((BAD,),["q2"]),((GOOD,),["q0"]),
                                 ((BAD,GOOD),list(PHASES)),(("task_completion_recorded",),list(PHASES))]:
            r=create(context).decide(5,selection=FRAME)
            self.assertEqual(r["phases"],expected)
            self.assertFalse(r["automatic_defender_action_authorized"])
            self.assertIsNone(r["valid_until_ns"])

    def test_boundaries(self):
        for tick in (4,32):
            self.assertEqual(create().decide(tick,selection=FRAME)["phases"],list(PHASES))
        r=create()
        self.assertEqual(r.decide(4,selection=FRAME)["selection_status"],"unavailable")
        self.assertEqual(r.decide(5,selection=FRAME)["selection_status"],"unavailable")

    def test_bad_arguments(self):
        for kwargs in (dict(lo=True),dict(lo=9),dict(available_ns=1),dict(trace=" "),
                       dict(lines=((1,False),(-1,0))),dict(arguments=((9,6),)),
                       dict(arguments=((9,9),(8,7))),dict(arguments=((9,5),(8,7))),
                       dict(source="other"),dict(binding=(*KEY[:-1],"sibling"))):
            r=create().decide(6,selection=replace(FRAME,**kwargs))
            self.assertEqual(r["phases"],list(PHASES))

    def test_profile(self):
        obs=create()
        self.assertEqual(obs.decide(5,selection=FRAME)["selection_status"],"observed")
        self.assertEqual(obs.decide(10,selection=replace(FRAME,recorded_ns=6,
                                                      available_ns=7))["phases"],list(PHASES))
        with self.assertRaises(ValueError):
            create(policy=replace(POLICY,source=SOURCE.upper()))
        with self.assertRaises(ValueError):
            create(policy=replace(POLICY,rights=POLICY.objects))
        with self.assertRaises(ValueError):
            create(policy=None).decide(5,selection=FRAME)
        self.assertNotIn("selection_status",create(policy=None).decide(5))
