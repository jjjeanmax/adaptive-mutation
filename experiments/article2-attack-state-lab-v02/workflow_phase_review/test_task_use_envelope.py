"""Oracle checks with small exact, exhaustive commit/rollback histories."""
from dataclasses import replace
from itertools import product
import unittest

from . import task_use_envelope as u
from .task_shared_assignment import Book, Job, Use


class Uses(unittest.TestCase):
    def setUp(self):
        self.roles = dict(a='ticket', b='ticket', c='case')
        self.job = Job(('h','i','b','r','s','t'), 'op', 1, 'slot')
        self.use = Use(self.job, 'batch', 'r', 'rev', 15, 16)
        self.p = u.Product(self.use, 'v', 17)
        self.book = Book('batch', 'r', 'rev', 8, (), (self.job,), True)
        self.d = u.Directory('index', 12, 'batch', tuple(self.roles.items()), True)
        self.q = u.Queue(self.p, 'index', (u.Block(True, (('op','v','a'),)),), True, 18)

    def test_histories(self):
        choices = [u.Block(c, tuple(('op','v', x) for x in group) or (('op','old','c'),))
                   for c in (True, False) for group in ('a', 'b', 'c', 'ac', '')]
        for n in range(4):
            for blocks in product(choices, repeat=n):
                possible = [((True,) if b.required else (True, False)) for b in blocks]
                horizons = [], []
                for mask in product(*possible):
                    actual = [{d for op,v,d in b.writes if v == 'v'}
                              for on,b in zip(mask, blocks) if on]
                    horizons[0].append(next(filter(bool, actual), set()))
                    horizons[1].append(set().union(*actual))
                outputs = u.recipients(blocks, 'op', 'v', self.roles)
                for target, results in zip(outputs, horizons, strict=True):
                    def oracle(groups):
                        return u.Bounds(set.intersection(*groups), set.union(*groups),
                                        any(not g for g in groups))
                    self.assertEqual(target.destinations, oracle(results))
                    self.assertEqual(target.roles, oracle([{self.roles[d] for d in g}
                                                          for g in results]))

    def test_role_not_one_recipient(self):
        first, total = u.recipients((u.Block(False,(('op','v','a'),)), u.Block(True,(('op','v','b'),)),
                                     u.Block(True,(('op','v','c'),))), 'op', 'v', self.roles)
        self.assertFalse(first.destinations.certain)
        self.assertEqual(first.roles.certain, {'ticket'})
        self.assertEqual(total.roles.certain, {'case', 'ticket'})

    def test_other_job_same_version(self):
        block = u.Block(True,(('other','v','c'), ('op','old','a')))
        for result in u.recipients((block,), 'op', 'v', self.roles):
            self.assertTrue(result.roles.empty_possible)
            self.assertFalse(result.roles.possible)

    def test_bad_blocks(self):
        for bad in (u.Block(1,(('op','v','a'),)), u.Block(True,(('op','v','d'),)), u.Block(False,()),
                    u.Block(True,(('op','v',''),)), u.Block(True,('va',))):
            with self.assertRaises(ValueError):
                u.recipients((bad,), 'op', 'v', self.roles)

    def verify(self, queues, directory=None):
        return u._verified(directory or self.d, self.book, {self.job.key:self.use},
                           (self.p,), queues, 19)

    def test_binding(self):
        self.assertEqual(self.verify(()), {})
        self.assertEqual(self.verify((self.q,))[self.job.key][1].roles.certain, {'ticket'})
        bad = replace(self.p, use=replace(self.use, job=replace(self.job,receiver='other')))
        for q in (replace(self.q, product=bad), replace(self.q, complete=False),
                  replace(self.q, product=replace(self.p, version='other')),
                  replace(self.q, directory_revision='other'), replace(self.q,received=16),
                  replace(self.q,received=19)):
            with self.assertRaises(ValueError):
                self.verify((q,))
        with self.assertRaises(ValueError):
            self.verify((self.q,self.q))

    def test_registry(self):
        for d in (replace(self.d, frozen=False), replace(self.d,received=19), replace(self.d,batch='other'),
                  replace(self.d,roles=(*self.d.roles,('a','case')))):
            with self.assertRaises(ValueError):
                self.verify((self.q,), d)
