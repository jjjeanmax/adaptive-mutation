"""Check the passive use evidence independently by perturbing linear inputs."""
from itertools import combinations
import unittest

import phase_request_linear_use as m


KEY = (1, 2, 3, 4, 5, 6, 7)
REV = (1, 2, 3)
GROUPS = (7, 9) * 6
ONES = (1,) * 12
ZERO = (0,) * 12


def frame(order=ONES, groups=GROUPS, program=ONES, end=120):
    def manifest(role, rev, data):
        return m.Manifest(role, rev, m.Observation(KEY, 5, 10, end, data))
    return m.Snapshot(KEY, REV, manifest('order', 1, order),
                      manifest('groups', 2, groups), manifest('program', 3, program))


def amend(f, role, **changes):
    old = getattr(f, role)
    doc = old._replace(observation=old.observation._replace(**changes))
    return f._replace(**{role: doc})


def dot(weights, values):
    return sum(a*b for a,b in zip(weights, values, strict=True))


def response_check(target, groups, weights):
    # The reference observes only output changes. Starting with identical
    # field values hides all balanced changes on the original input.
    x = [13] * 12
    before = dot(weights, x)
    desired = dot(target, x)
    order = owner = m.MATCH
    for i in range(len(x)):
        y = x.copy()
        y[i] += 1
        if dot(weights, y) - before != dot(target, y) - desired:
            order = m.MISMATCH
    for i, j in combinations(range(len(x)), 2):
        if groups[i] != groups[j]:
            continue
        y = x.copy()
        y[i] += 1
        y[j] -= 1
        if dot(weights, y) != before:
            owner = m.MISMATCH
    return order, owner


class LinearUse(unittest.TestCase):
    def missing(self, value, start=15, cut=20):
        self.assertEqual(m.inspect_use(value, start, cut, 8), m.Evidence(0, 0, 9, 0))

    def test_bindings(self):
        f = frame()
        self.missing(None)
        for role in ('order', 'groups', 'program'):
            doc = getattr(f, role)
            self.missing(f._replace(**{role:None}))
            self.missing(f._replace(**{role:doc._replace(role='other')}))
            self.missing(f._replace(**{role:doc._replace(revision=doc.revision+1)}))
            for n in range(len(KEY)):
                key = KEY[:n] + (99,) + KEY[n+1:]
                self.missing(amend(f, role, key=key))
        self.missing(f._replace(revisions=(True, 2, 3)))
        self.missing(f._replace(revisions=(2, 2, 3)))
        self.missing(f._replace(key=(True, *KEY[1:])))
        self.missing(f._replace(groups=f.program, program=f.groups))

    def test_availability_and_expiration(self):
        f = frame(end=2*m.MAX_AGE)
        for role in ('order', 'groups', 'program'):
            for bad in (dict(created=-1), dict(created=11), dict(received=20),
                        dict(received=21), dict(end=20), dict(end=19)):
                self.missing(amend(f, role, **bad))
            short = amend(f, role, received=19, end=21)
            self.assertEqual(m.inspect_use(short, 15, 20, 8), m.Evidence(1, 1, 9, 21))
        for start, cut in ((-1, 20), (20, 20), (21, 20), (15, 15+m.MAX_AGE),
                           (True, 20), (15, 20.0)):
            self.missing(f, start, cut)
        self.assertEqual(m.inspect_use(f, 15, 14+m.MAX_AGE, 8).until, 15+m.MAX_AGE)

    def test_domain_and_zero_weights(self):
        for role in ('order', 'groups', 'program'):
            for data in (ONES[:-1], ONES+(1,), list(ONES), (True, *ONES[1:]),
                         (m.MAX_ID+1, *ONES[1:])):
                self.missing(amend(frame(), role, data=data))
        self.missing(frame(groups=ZERO))
        for bad in (-m.LIMIT-1, m.LIMIT+1):
            self.missing(frame(program=(bad, *ONES[1:])))
            self.missing(frame(order=(bad, *ONES[1:])))
        for w in (ZERO, (m.LIMIT, -m.LIMIT)*6):
            f = frame(order=w, program=w, groups=(1, m.MAX_ID)*6)
            self.assertEqual(m.inspect_use(f, 15, 20, 1), m.Evidence(1, 1, 1, 120))
        self.assertEqual(m.inspect_use(frame(program=ZERO), 15, 20, 8),
                         m.Evidence(-1, 1, 8, 120))

    def test_pair_perturbations(self):
        for groups in (GROUPS, ONES, tuple(range(1, 13)), (7, 2, 8, 2)*3):
            for i,j in combinations(range(12), 2):
                weights = list(ONES)
                weights[i] += 2
                weights[j] -= 2
                self.assertEqual(dot(ONES, ONES), dot(weights, ONES))
                for target in (ONES, tuple(weights)):
                    result = m.inspect_use(frame(target, groups, tuple(weights)), 15, 20, 8)
                    self.assertEqual((result.order, result.owner),
                                     response_check(target, groups, weights))

    def test_phase_sets(self):
        f = frame()
        for bad in (0, -1, 64, True, 8.0, None):
            self.assertEqual(m.inspect_use(f, 15, 20, bad), m.Evidence(0, 0, 63, 0))
        conflict = (2, 0, *ONES[2:])
        for prior in range(1, 64):
            for case, add in ((f, True), (None, True), (frame(program=ZERO), False),
                              (frame(conflict, GROUPS, conflict), False),
                              (frame(program=conflict), False)):
                mask = m.inspect_use(case, 15, 20, prior).phases
                self.assertEqual(mask & prior, prior)
                self.assertEqual(mask, prior | int(add))
