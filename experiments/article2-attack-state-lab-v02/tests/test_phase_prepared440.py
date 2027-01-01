import unittest
from itertools import product

from phase_prepared440 import Alternatives, Branches, OPS, ShortMemory


class PreparedTest(unittest.TestCase):
    def setUp(self):
        self.model = ShortMemory(3,{((),'C'):1, ((('O',200),),'C'):8,
                                    ((('H',None),),'C'):16})
        self.b = Branches(self.model)

    def test_equivalent_to_cursor(self):
        for ops in product('OHC',repeat=4):
            for codes in product([None,200],repeat=4):
                a,s = self.b.stream(),self.model.cursor()
                for i,(op,code) in enumerate(zip(ops,codes)):
                    self.assertEqual(a.answers,tuple(self.model.table.get((s.history,x),63)
                                                     for x in OPS))
                    self.assertEqual(a.issue(i,op),s.issue(i,op))
                    a.finish(i,code)
                    s.finish(code)

    def test_sequential(self):
        a = self.b.stream()
        for seq in (True,1,-1):
            with self.assertRaises(ValueError):
                a.issue(seq,'C')
        with self.assertRaises(ValueError):
            a.finish(0,200)
        a.issue(0,'O')
        with self.assertRaises(ValueError):
            a.issue(0,'H')
        with self.assertRaises(ValueError):
            a.finish(1,200)
        a.finish(0,200)
        with self.assertRaises(ValueError):
            a.finish(0,200)
        self.assertEqual(a.issue(1,'C'),8)

    def test_delayed_choice(self):
        p = Alternatives(self.b)
        self.assertEqual(p.issue('O'),((63,63),))
        p.registered(200,False)
        self.assertEqual(set(p.issue('H')),{(0,63),(63,0)})
        p.registered(200,True)
        p.returned(0,200)
        p.returned(1,200)
        self.assertEqual(set(p.issue('C')),{(8,16),(16,8)})

    def test_differing_returns_resolve_only_after_completion(self):
        for status in (200,401):
            p = Alternatives(self.b)
            p.issue('O')
            p.registered(status,False)
            self.assertEqual(set(p.issue('C')),{(0,1),(1,0)})
            p.registered(200,True)
            p.returned(0,200)
            p.returned(1,status)
            self.assertEqual(len(p.states),2 if status==200 else 1)

    def test_unknown_completion(self):
        p = Alternatives(self.b)
        p.issue('O')
        with self.assertRaises(ValueError):
            p.issue('O')
        p.registered(401,False)
        with self.assertRaises(ValueError):
            p.returned(0,200)

    def test_merge_after_three_new_completions(self):
        p = Alternatives(self.b)
        for op in 'OH':
            p.issue(op)
            p.registered(200,False)
        for j in (0,1):
            p.returned(j,200)
        for _ in range(3):
            for j in (0,1):
                p.issue('C')
                p.registered(200,False)
                p.returned(j,200)
        self.assertEqual(len(p.states),1)
