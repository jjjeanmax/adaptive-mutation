import unittest
from itertools import product

from phase_request_cell_limit import (observe, Prior, Limit, Binding, Snapshot,
                                      ALL, LIMIT, Call)
from phase_request_history import Query
from phase_request_tasks import Scope
from phase_request_joint_view import Field, Catalog


class TestCellLimit(unittest.TestCase):
    def setUp(self):
        self.table = tuple(product(range(2), repeat=4))
        self.call = Call(Scope('s','t',1), Query('r','table',2,'GET'),0)
        self.b = Binding(self.call, 'v1', 'analyst', 'sink')
        self.p = Prior(self.b, self.labels(0,1), 11)
        self.c = Catalog(2, 0, 'v1', (('index', self.labels(0,2)),
                                       ('values', self.labels(0,3))))
        self.fields = self.inputs(0,2)
        self.limit = Limit(self.b, 2, 4, 20)
        self.reply = Snapshot('q', self.limit)

    def inputs(self, i, j):
        return tuple(Field(self.call, 'v1', tuple(r[k] for r in self.table), 14)
                     for k in (i,j))

    def labels(self, i, j):
        return tuple(2*r[i]+r[j] for r in self.table)

    def run_case(self, **kw):
        base = dict(binding=self.b, prior=self.p, catalog=self.c, fields=self.fields,
                    reply=self.reply, start=10, requested=17, at=25, nonce='q')
        base.update(kw)
        return observe(**base)

    def test_cells(self):
        for i,j in ((0,2),(0,3)):
            for a,b in product(range(4), repeat=2):
                if a==b:
                    continue
                prev = self.p._replace(rows=self.labels(a,b))
                for n in (4,8,16):
                    got = self.run_case(prior=prev, fields=self.inputs(j,i),
                        reply=Snapshot('q',self.limit._replace(cells=n)), classroom=True)
                    expected = 2 ** len({a,b,i,j})
                    self.assertEqual(got.cells,expected)
                    self.assertEqual(got.status, 'over' if expected>n else 'within')
                    self.assertEqual(got.phases, 1 if expected<=n else {2:8,3:32}[j])

    def test_policy_is_not_phase(self):
        for flag in (None,False,1,'classroom'):
            out = self.run_case(classroom=flag)
            self.assertEqual((out.status,out.phases), ('over', ALL))
        self.assertEqual(self.run_case(reply=Snapshot('q',self.limit._replace(cells=8))).phases, ALL)
        self.assertEqual(self.run_case(catalog=self.c._replace(
            groups=self.c.groups+(('values', self.labels(0,2)),)), classroom=True).phases, ALL)

    def test_crossed_binding(self):
        for wrong in (self.b._replace(edition='v2'),self.b._replace(receiver='wrong'),
                      self.b._replace(worker='other'),self.b._replace(call=self.call._replace(
                        scope=Scope('s','t',2))), self.b._replace(call=self.call._replace(
                        scope=Scope('s','u',1))), self.b._replace(call=self.call._replace(
                        query=Query('wrong','table',2,'GET')))):
            self.assertEqual(self.run_case(prior=self.p._replace(binding=wrong)).status,'unknown')
            self.assertEqual(self.run_case(reply=Snapshot('q', self.limit._replace(
                binding=wrong))).status,'unknown')

    def test_invalid_or_late(self):
        for kw in (dict(start=12),dict(requested=13),dict(at=20),
                   dict(at=17+LIMIT),dict(nonce='other'),dict(reply=None),dict(prior=None),
                   dict(prior=self.p._replace(rows=(0,)*15)),dict(binding=False),
                   dict(fields=(self.fields[0],)),dict(fields=None),dict(catalog=None),
                   dict(reply=Snapshot('q', self.limit._replace(received=16))),
                   dict(reply=Snapshot('q', self.limit._replace(cells=True)))):
            ans = self.run_case(**kw,classroom=True)
            self.assertEqual((ans.status,ans.phases),('unknown',ALL))

    def test_stale_information(self):
        for item in (self.limit._replace(revision=3),self.limit._replace(cells=8),
                     self.limit._replace(received=25)):
            self.assertEqual(self.run_case(notice=item).status,'unknown')
        self.assertEqual(self.run_case(notice=self.limit._replace(
            revision=1,cells=8)).status,'over')
        # A caller given only stale but consistent information cannot
        # identify the current limit. This must not become an attribution.
        cached = self.limit._replace(revision=1,cells=8)
        out = self.run_case(notice=cached, reply=Snapshot('q',cached))
        self.assertEqual((out.status,out.phases),('within',ALL))
