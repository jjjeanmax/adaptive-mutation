from unittest import TestCase
from unittest.mock import patch

from phase_service_recovery426 import Receipts, Repair, restrict


class Seen(TestCase):
    def setUp(self):
        self.t = 10
        self.r = Receipts(lambda: self.t)
        self.r.arrived((5,1),2,'O')

    def test_strictly_prior(self):
        self.assertEqual(self.r.snapshot((5,1),3),(10,None))
        self.t+=1
        self.assertEqual(self.r.snapshot((5,1),3,(0,1)),(11,'O',None))

    def test_no_crossover(self):
        self.t+=2
        for key,rank in [((6,1),3),((5,2),3),((5,1),2),((5,1),4)]:
            self.assertEqual(self.r.snapshot(key,rank),(12,None))

    def test_no_reuse(self):
        self.t+=1
        self.r.arrived((5,2),0,'C')
        for key,rank in [((5,2),0),((5,1),3)]:
            with self.assertRaises(ValueError):
                self.r.arrived(key,rank,'O')
        self.t+=2
        self.assertEqual(self.r.snapshot((5,2),1),(13,'C'))

    def test_invalid(self):
        for key,rank in [((5,0),0),((False,1),2),((1,1),True),((1,),1)]:
            with self.assertRaises(ValueError):
                self.r.snapshot(key,rank)
        with self.assertRaises(ValueError):
            self.r.snapshot((5,1),3,(-1,))
        with self.assertRaises(ValueError):
            self.r.arrived((5,1),4,'invalid')


class Bound(TestCase):
    def setUp(self):
        p = patch('phase_service_recovery426.Stream')
        self.s = p.start().return_value
        self.addCleanup(p.stop)
        self.s.issue.return_value=8
        self.r = Repair(None,None)

    def test_forget_opening_after_loss(self):
        self.assertEqual(self.r.issue(0,'O',witness=True),13)
        self.r.finish(200)
        self.assertEqual(self.r.issue(2,'C',witness=True),8)
        self.r.finish(200)
        self.assertEqual(self.r.issue(3,'C',witness=True),8)

    def test_insert_only_immediate(self):
        self.assertEqual(self.r.issue(3,'C',prior='O'),8)
        self.assertEqual([x.args for x in self.s.issue.call_args_list],
                         [(2,'POST','O'),(3,'GET','C')])
        self.s.finish.assert_called_once_with(None)

    def test_invalid_and_incomplete(self):
        for n,t in ((0,'O'),(1,'!'),(True,None)):
            with self.assertRaises(ValueError):
                self.r.issue(n,'D',prior=t)
        self.s.issue.assert_not_called()
        self.r.issue(0,'C')
        with self.assertRaises(ValueError):
            self.r.issue(1,'O')
        with self.assertRaises(ValueError):
            self.r.finish(True)
        self.r.finish(200)
        with self.assertRaises(ValueError):
            self.r.finish(None)

    def test_only_compatible_singletons(self):
        for a in range(1,64):
            for b in range(1,64):
                v=restrict(a,b)
                self.assertIn(v,(a,b))
                self.assertEqual(v&a,v)
                if v!=a:
                    self.assertTrue(a.bit_count()>1 and v.bit_count()==1)
        self.assertEqual(restrict(7,4),4)
