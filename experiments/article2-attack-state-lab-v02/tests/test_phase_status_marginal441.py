import unittest

from phase_status_marginal441 import Marginal


class MarginalTest(unittest.TestCase):
    def setUp(self):
        def line(x,y,z,q):
            return [('G',x,1),('D',y,2),('C',z,3),('J',200,q)]
        self.m = Marginal([line(200,201,404,4),line(201,200,200,5),line(404,200,201,5)])

    def test_once_per_training_position(self):
        self.assertEqual(self.m.size,12)
        self.assertEqual(self.m.prior,(0,1/4,1/4,1/4,1/12,1/6))
        self.assertEqual(self.m.table[(),'G'][1],(3+1/4)/4)
        self.assertAlmostEqual(self.m.table[(('G',None),('D',None),('C',None)),'J'][4],
                               (1+1/12)/4)
        for p in self.m.table.values():
            self.assertAlmostEqual(sum(p),1.0)

    def test_noncontiguous(self):
        for x,y,z,q in [(None,201,None,4),(None,200,None,5),(200,None,404,4)]:
            c = self.m.policy().cursor()
            for i,(op,code) in enumerate(zip('GDC',(x,y,z))):
                c.issue(i,op)
                c.finish(code)
            self.assertEqual(c.issue(3,'J'),1<<q)
            with self.assertRaises(ValueError):
                c.issue(4,'D')

    def test_insufficient_evidence(self):
        self.assertEqual(self.m.policy().cursor().issue(0,'C'),63)
        self.assertEqual(self.m.policy(.95).cursor().issue(0,'G'),63)
        for t in (True,-1,1.1,float('nan')):
            with self.assertRaises(ValueError):
                self.m.policy(t)

    def test_training_data(self):
        for data in ([],[[('D',None,1)]],[[('?',201,1)]],[[('G',200,True)]],
                     [[('D',1000,1)]],[[('G',200,6)]]):
            with self.assertRaises(ValueError):
                Marginal(data)
