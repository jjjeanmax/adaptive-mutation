from collections import Counter
from fractions import Fraction
import unittest

from alerts92 import fold, metric, model
from bari91 import bounds

X=('type','channel','from','to')
Y=('type','channel','other','to')
Z=('another','channel','other','to')


class AlertTests(unittest.TestCase):
    def test_held_site_and_calendar_gap_excluded(self):
        data=[('A',1,X,1),('B',1,X,0),('B',5,X,1),('A',6,X,0),
              ('B',6,X,1),('A',6,Y,1)]
        _,summary=fold(data,'A')
        self.assertEqual((summary['train'],summary['test'],summary['test_fp']),(1,2,1))
        self.assertEqual(summary['metrics']['with_zones']['brier'],'1/2')

    def test_missing_group_uses_parent(self):
        score=model([(X,1),(Z,0)])
        self.assertEqual(score(Y)[1:],(Fraction(1,2),Fraction(11,21),Fraction(11,21)))
        self.assertEqual(score(('new',)*4)[1:],(Fraction(1,2),)*3)
        self.assertEqual(score(X)[-1],Fraction(241,441))

    def test_exact_brier_and_ece(self):
        c=Counter({(Fraction(1,10),1):1,(Fraction(1,20),0):2,(Fraction(1),1):1})
        self.assertEqual(metric(c),dict(n=4,brier='163/800',ece='1/4'))

    def test_indistinguishable_pairs(self):
        result=bounds([(('site',X),1),(('site',X),0),(('other',X),0)])
        self.assertEqual(result['mixed_cases'],2)
        self.assertEqual(result['separate_max_correct_at_5pct'],[1,0])


if __name__=='__main__':
    unittest.main()
