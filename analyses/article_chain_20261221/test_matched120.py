import unittest

from matched120 import METHODS, FIELDS, both, tally


class Matched(unittest.TestCase):
    def test_sides(self):
        yes={k:True for k in FIELDS}
        part=dict(yes,guaranteed=False)
        self.assertEqual(both([yes,part]),part)
        self.assertEqual(both([part,yes]),part)

    def test_intersection_before_comparison(self):
        def row(value):
            return dict.fromkeys(FIELDS,value)
        a={k:{i:row(i in (1,2)) for i in range(4)} for k in METHODS}
        b={k:{i:row(i in (1,3)) for i in range(4)} for k in METHODS}
        a['ten']={i:row(i in (2,3)) for i in range(4)}
        result=tally(a,b)['guaranteed']
        self.assertEqual(result['renew'],dict(single=2,bursts=2,joint=1,gained=0,lost=0))
        self.assertEqual(result['ten'],dict(single=2,bursts=2,joint=1,gained=1,lost=1))


if __name__=='__main__':
    unittest.main()
