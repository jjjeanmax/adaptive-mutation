"""Shadow observer. No network, timers or test data external to each case."""
from dataclasses import replace
import unittest

from .task_choice_cells import (ALL, DEADLINE, Attempt, Arguments, Grid, Sample, StagedChoice,
                                partition)
from .test_task_selection import BAD, GOOD, POLICY, FRAME, PHASES, create


LINES = ((-1, 0), (1, 0))
CELLS = ((-2, 0), (1, 2))
GRID = Grid(LINES, CELLS, 0)
JOB = Attempt("g", "assignment", 0, "worker")
ARGS = Arguments(POLICY, FRAME.arguments)
SAMPLE = Sample(JOB, GRID, GRID.encode(1), 4)


class CellsTests(unittest.TestCase):
    def test_bounds_and_ties(self):
        self.assertEqual(partition(LINES, -2, 2, 2, 2, 3, 0), CELLS)
        tie = ((1, 3), (1, 3))
        self.assertEqual(partition(tie, -2, 2, 2, 2, 3, 0), ((-2, -1), (0, 2)))
        self.assertEqual(Grid(tie, CELLS, 1).possible, (1, 1))
        self.assertEqual([GRID.encode(i) for i in range(-2, 3)], [0, 0, 0, 1, 1])
        self.assertEqual(Grid(LINES, CELLS, 1).possible, (3, 3))
        for value in (True, -3, 3, 1.0, None):
            with self.assertRaises(ValueError):
                GRID.encode(value)
        for widths in [(2, 3, 3, 0), (2, 1, 2, 0), (True, 1, 5, 0), (1, 5, 5, -1)]:
            with self.assertRaises(ValueError):
                partition(LINES, -2, 2, *widths)
        with self.assertRaises(ValueError):
            Grid(LINES, ((-2, 0), (2, 3)), 0)

    def test_unbound_or_overlapping(self):
        for other in (replace(JOB), replace(JOB, run=1), replace(JOB, task="neighbor"),
                      replace(JOB, worker="other"), replace(JOB, group="other")):
            p = StagedChoice(JOB, GRID, 1, 2)
            self.assertEqual(p.observe(other, GRID, ARGS, SAMPLE, 5, unique=True), ALL)
            self.assertEqual(p.observe(JOB, GRID, ARGS, SAMPLE, 6, unique=True), ALL)
        for flag in (1, None, False):
            p = StagedChoice(JOB, GRID, 1, 2)
            self.assertEqual(p.observe(JOB, GRID, ARGS, SAMPLE, 5, unique=flag), ALL)

    def test_cancellation_and_deadlines(self):
        for end in (1, DEADLINE + 1):
            with self.assertRaises(ValueError):
                StagedChoice(JOB, GRID, 1, end)
        p = StagedChoice(JOB, GRID, 1, 2)
        p.cancel()
        self.assertEqual(p.observe(JOB, GRID, ARGS, SAMPLE, 5, unique=True), ALL)
        for tick in (4, 3, 4+DEADLINE):
            p = StagedChoice(JOB, GRID, 1, 2)
            self.assertEqual(p.observe(JOB, GRID, ARGS, SAMPLE, tick, unique=True), ALL)
        p = StagedChoice(JOB, GRID, 1, 2)
        self.assertEqual(p.observe(JOB, GRID, ARGS, SAMPLE, 3+DEADLINE, unique=True), 5)

    def test_cannot_relabel_sample(self):
        other = Grid(LINES[::-1], CELLS, 0)
        for kw in (dict(attempt=replace(JOB)), dict(grid=other), dict(at=2),
                   dict(at=5), dict(index=True), dict(index=2)):
            p = StagedChoice(JOB, GRID, 1, 2)
            self.assertEqual(p.observe(JOB, GRID, ARGS, replace(SAMPLE, **kw), 5, unique=True), ALL)
        p = StagedChoice(JOB, GRID, 1, 2)
        self.assertEqual(p.observe(JOB, other, ARGS, SAMPLE, 5, unique=True), ALL)

    def test_adapter_and_role(self):
        for facts, phases in [((), ["q0", "q2"]), ((BAD,), ["q2"]), ((GOOD,), ["q0"]),
                              ((BAD, GOOD), list(PHASES)),
                              (("task_completion_recorded",), list(PHASES))]:
            observer = create(facts)
            p = StagedChoice(JOB, GRID, 1, 2, observer=observer)
            r = p.observe_task(observer, JOB, GRID, ARGS, SAMPLE, 5, unique=True)
            self.assertEqual(r["phases"], phases)
            self.assertFalse(r["automatic_defender_action_authorized"])
        observer = create()
        p = StagedChoice(JOB, GRID, 1, 2, observer=observer)
        updated = Arguments(POLICY, FRAME.arguments[::-1])
        r = p.observe_task(observer, JOB, GRID, updated, SAMPLE, 5, unique=True)
        self.assertEqual(r["phases"], ["q0", "q1"])
        r = p.observe_task(observer, JOB, GRID, updated, SAMPLE, 6, unique=True)
        self.assertEqual(r["phases"], list(PHASES))

    def test_sibling_and_policy_ttl(self):
        obs, sibling = create(), create()
        p = StagedChoice(JOB, GRID, 1, 2, observer=obs)
        before = sibling.last_tick
        with self.assertRaises(ValueError):
            p.observe_task(sibling, JOB, GRID, ARGS, SAMPLE, 5, unique=True)
        self.assertEqual(sibling.last_tick, before)
        for operands, tick in ((ARGS, 34), (Arguments(replace(POLICY), FRAME.arguments), 5)):
            obs = create()
            p = StagedChoice(JOB, GRID, 1, 2, observer=obs)
            row = p.observe_task(obs, JOB, GRID, operands, SAMPLE, tick, unique=True)
            self.assertEqual(row["phases"], list(PHASES))
