"""Falsification on invented records only. No timing or quality claims."""
from dataclasses import replace
from itertools import permutations, product
import json
import unittest

from . import task_shared_assignment as s
from .task_cohort import events
from .task_injections import allowed, project
from .test_task_cohort import KEY, OTHER, SOURCES, paired, find


def graphs(m, n):
    for masks in product(range(1 << n), repeat=m):
        rows = tuple(frozenset(j for j in range(n) if k >> j & 1) for k in masks)
        yield rows, [p for p in permutations(range(n), m) if all(j in v for j, v in zip(p, rows))]


class Projection(unittest.TestCase):
    def test_graphs(self):
        count = 0
        for m, n in ((2, 3), (3, 3), (3, 4), (4, 4)):
            for rows, covers in graphs(m, n):
                self.assertEqual(allowed(rows), tuple(map(frozenset, zip(*covers))) or None)
                count += 1
        self.assertEqual(count, 70208)

    def test_joint_projections(self):
        for (a, x), (b, y) in product(graphs(2, 2), repeat=2):
            self.assertEqual(project((a, b)), tuple(map(frozenset, zip(*(x+y)))) or None)

    def test_mixing_creates_unsupported_assignment(self):
        worlds = (({1}, {1, 2}), ({1, 2}, {2}))
        self.assertEqual(project(worlds), ({1}, {2}))
        for rule in ('separate', 'mixed'):
            self.assertEqual(project(worlds, rule), ({1, 2}, {1, 2}))


JOBS = tuple(s.Job(key, 'op-'+key[-1]+'-1', 1, 'recipient-'+key[-1]) for key in (KEY, OTHER))
BOOK = s.Book('batch', KEY[3], 'revision', 0,
              (s.Slot('a', 'ticket', None), s.Slot('b', None, 'case')), JOBS, True)
USES = tuple(s.Use(j, BOOK.batch, KEY[3], 'revision', 3, 4) for j in JOBS)


def report(source, choices):
    pairs = tuple((job, tuple(opts)) for job, opts in zip(JOBS, choices) if opts)
    return s.Channel(source, 'batch', KEY[3], 'revision', 1, pairs)


VIEWS = tuple(report(name, ('a', 'b')) for name in s.CHANNELS)
BAD = tuple(report(name, ('b', 'a')) for name in s.CHANNELS)


def run(phase='q3', *, channels=VIEWS, book=BOOK, uses=USES, journal=None, error=None,
        rule='shared', domains=s.SINGLE, ttl=20, change=None):
    observer = s.AssignmentCohort([KEY, OTHER], SOURCES, journal or s.Journal(), ttl,
                                   domains=domains, rule=rule)
    grouped = []
    for job in JOBS:
        b = paired(phase, key=job.key)
        for src in ('dispatch', 'process', 'orders', 'anchors'):
            find(b, src)['items'] = []
        if change:
            change(b, job)
        grouped.extend((9, json.dumps(e)) for e in b)
    return observer.estimate(10, events(grouped, SOURCES), book, channels, 2, uses, error=error)


def phases(**kwargs):
    rows = run(**kwargs)
    assert all(not x['automatic_defender_action_authorized'] for x in rows)
    return [x['phases'] for x in rows]


class Assignment(unittest.TestCase):
    def test_all_phases(self):
        for q in ('q1', 'q2', 'q3', 'q4', 'q5'):
            rows = run(q)
            self.assertEqual([x['phases'] for x in rows], [['q0'], [q]])
            self.assertEqual([x['valid_until_ns'] for x in rows], [20, 20])
            self.assertTrue(all(x['issued_ns'] is None for x in rows))
            self.assertEqual(phases(phase=q, channels=()), [['q0', q]]*2)

    def test_joint_beats_mixing(self):
        c = (report('scheduler', ('a', '')), report('recipient', ('', 'b')))
        self.assertEqual(phases(channels=c), [['q0'], ['q3']])
        for rule in ('mixed', 'separate'):
            self.assertEqual(phases(channels=c, rule=rule), [['q0', 'q3']]*2)

    def test_misleading_and_dependent(self):
        self.assertEqual(phases(channels=BAD[:1]+VIEWS[1:]), [['q0'], ['q3']])
        self.assertEqual(phases(channels=BAD[:2]+VIEWS[2:]), [['q3'], ['q0']])
        self.assertEqual(phases(channels=BAD[:2]+VIEWS[2:], domains=s.DEPENDENT),
                         [['q0', 'q3']]*2)
        self.assertEqual(phases(channels=BAD, domains=s.DEPENDENT), [['q3'], ['q0']])
        impossible = tuple(report(k, ('a','a')) for k in s.CHANNELS)
        self.assertEqual(phases(channels=impossible), [['q0', 'q3']]*2)

    def test_unavailable_registry_execution_or_channel(self):
        c, *rest = VIEWS
        for field in (dict(received=2), dict(batch='old'), dict(resource='other'),
                      dict(revision='other'), dict(source='worker'), dict(rows=(c.rows[1],)*2),
                      dict(rows=((JOBS[0], ('unknown',)),))):
            self.assertEqual(phases(channels=(replace(c, **field), *rest)), [['q0', 'q3']]*2)
        for field in (dict(used=8), dict(used=1), dict(received=1), dict(job=JOBS[1]), dict(revision='past'),
                      dict(job=replace(JOBS[0], version=True)), dict(job=replace(JOBS[0], receiver='old'))):
            self.assertEqual(phases(uses=(replace(USES[0], **field), USES[1])), [['q0', 'q3']]*2)
        for field in (dict(complete=False), dict(received=2), dict(slots=(BOOK.slots[0],)*2),
                      dict(slots=(BOOK.slots[0], s.Slot('b',None,None))), dict(jobs=JOBS[:1])):
            self.assertEqual(phases(book=replace(BOOK, **field)), [['q0', 'q3']]*2)
        self.assertEqual(phases(ttl=10), [['q0', 'q3']]*2)

    def test_one_use_even_after_invalid_execution(self):
        journal = s.Journal()
        self.assertEqual(phases(uses=(), journal=journal), [['q0', 'q3']]*2)
        self.assertEqual(phases(journal=journal), [['q0', 'q3']]*2)

    def test_homogeneous_book_supplies_role(self):
        same = replace(BOOK, slots=(BOOK.slots[0], s.Slot('b', 'ticket-2', None)))
        self.assertEqual(phases(channels=(), book=same), [['q0'], ['q0']])

    def test_no_single_assignment_when_infeasible(self):
        c = (report('scheduler', ('a', 'b')), report('recipient', ('a', 'a')),
             report('worker', ('b', 'b')))
        for x in run(channels=c):
            self.assertFalse(x['assignment_applied'])
            self.assertEqual(x['assignment_status'], 'infeasible_shared')
        self.assertEqual(phases(channels=c, rule='mixed'), [['q0'], ['q3']])

    def test_prior_veto(self):
        def partial(batch, job):
            if job == JOBS[0]:
                find(batch, 'audit')['complete'] = False
        for args in (dict(change=partial), dict(error=True)):
            self.assertTrue(all(len(p)>1 for p in phases(**args)))
