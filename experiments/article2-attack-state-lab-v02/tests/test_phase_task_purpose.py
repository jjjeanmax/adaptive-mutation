import itertools
import unittest

from phase_task_purpose import Dispatch, PurposeCatalog, Read, Task


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.task = Task('svc','session','v','scope','domain','child')
        self.rows = {k:frozenset(v) for k,v in
                     [('p','ca'),('q','cb'),('r','cabd'),('s','c')]}
        self.lookup = PurposeCatalog('svc','v',self.rows)
        self.now = Read(self.task,'c',100,3)
        self.before = Read(self.task,'a',81,2)
        self.dispatch = Dispatch(self.task,frozenset('ca'),80,1)

    def test_exhaustive_positive_evidence(self):
        for bits in itertools.product((0,1), repeat=5):
            seen = frozenset(k for k,v in zip('abcde',bits) if v) | {'c'}
            want = {k for k,v in self.rows.items() if not seen-v}
            result = self.lookup.estimate(self.now,(),self.dispatch._replace(objects=seen))
            self.assertEqual(result.compatible,want or set(self.rows))
            self.assertEqual(result.reason,'compatible' if want else 'outside_catalog')
            self.assertTrue(result.used_dispatch)

    def test_clock_and_order(self):
        f = self.lookup.estimate
        d = self.dispatch._replace(received=100)
        self.assertEqual(f(self.now,(),d).compatible,set(self.rows))
        self.assertEqual(f(self.now,(),d,serialized=True).compatible,{'p','r'})
        self.assertFalse(f(self.now,(),self.dispatch,margin=10).used_dispatch)
        self.assertTrue(f(self.now,(),self.dispatch,margin=9).used_dispatch)
        for serialized in [True,False]:
            answer = f(self.now,(self.before,),d._replace(received=101,objects=frozenset('x')),
                       serialized=serialized)
            self.assertFalse(answer.used_dispatch)
            self.assertEqual(answer.compatible,{'p','r'})

    def test_scope_and_conflict(self):
        for i in range(len(self.task)):
            other = self.task._replace(**{self.task._fields[i]:'different'})
            for result in (self.lookup.estimate(self.now,(self.before._replace(task=other),)),
                           self.lookup.estimate(self.now,(),self.dispatch._replace(task=other))):
                self.assertEqual(result.reason,'unbound')
                self.assertEqual(result.compatible,set(self.rows))
        result = self.lookup.estimate(self.now,(self.before,),
                                      self.dispatch._replace(objects=frozenset('cb')))
        self.assertEqual(result.reason,'inconsistent')
        self.assertEqual(result.compatible,set(self.rows))

    def test_monotonicity_no_forecasting_absence(self):
        initial = self.lookup.estimate(self.now,(self.before,))
        self.assertEqual(initial.compatible,{'p','r'})
        self.assertEqual(self.lookup.estimate(self.now,(self.before,),
                         self.dispatch._replace(objects=frozenset('cab'))).compatible,{'r'})
        self.assertEqual(initial.compatible,{'p','r'})

    def test_bad_evidence(self):
        f = self.lookup.estimate
        for result in (f(None),f(self.now,margin=-1),f(self.now,(None,)),
                       f(self.now,(),self.dispatch._replace(received=True)),
                       f(self.now,(self.before,)*2,serialized=True),
                       f(self.now,(),self.dispatch._replace(objects=frozenset()))):
            self.assertEqual(result.reason,'unbound')
        with self.assertRaises(ValueError):
            PurposeCatalog('svc','v',{'p':frozenset()})
