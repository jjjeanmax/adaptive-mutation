import unittest
from collections import Counter
from phase_cross481a import observe, agreement, Switch, Prefix, Paths, out_of_source


class CrossSourceTests(unittest.TestCase):
    def test_strict_and_net(self):
        key = ('O',1,4)
        one,two = Counter(),Counter()
        for row in (one,two):
            observe(row,2,1,4,True)
            observe(row,2,1,4,False)
        folds = ({key:one},{key:two})
        self.assertIn(key,agreement(folds,True))
        observe(one,0,1,4,False)
        self.assertNotIn(key,agreement(folds,True))
        self.assertIn(key,agreement(folds,False))
        self.assertFalse(agreement((folds[0],{}),False))

    def test_bad_first(self):
        key=('R',1,32)
        row=Counter()
        observe(row,0,1,32,True)
        for _ in range(20):
            observe(row,5,1,32,False)
        self.assertFalse(agreement(({key:row},{key:row}),False))

    def test_loss_of_coverage_even_without_loss_of_singleton(self):
        row=Counter()
        observe(row,1,3,1,True)
        observe(row,0,3,1,False)
        self.assertEqual((row['loss'],row['harm'],row['gain']),(0,1,1))
        with self.assertRaises(ValueError):
            observe(row,True,3,1,False)

    def test_immutable_prefix(self):
        obj=Switch.__new__(Switch)
        class Stub:
            def advance(self,prefix,op):
                return (op,1,2),Prefix(4,('G',))
        obj.paths=Stub()
        obj.joint={('G',1,2)}
        obj.net=set()
        p=Prefix()
        out,t=obj.step(p,'G')
        self.assertEqual(out,(1,2,2,1,3))
        self.assertEqual(obj.step(p,'G'),(out,t))
        self.assertEqual(p,Prefix())
        self.assertEqual(t.state,4)

    def test_boundaries_and_reset(self):
        class Stub:
            def advance(self,prefix,op):
                return (op,1,2),Prefix(1)
        lines=[[('G',200,1),('G',409,1),('G',200,0)],[('G',200,1)]]
        row=out_of_source(Stub(),lines)['G',1,2]
        self.assertEqual((row['n'],row['first_gain'],row['first_loss']),(4,2,1))
        with self.assertRaises(ValueError):
            Paths.__new__(Paths).advance(Prefix(),'')
        with self.assertRaises(ValueError):
            Switch([lines,lines])
