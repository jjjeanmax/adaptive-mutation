import unittest

from capture211 import stable, prior, Comparison
from score211 import decode, cells, add


class ReplayTests(unittest.TestCase):
    def test_reset_after_gap_and_unmatched(self):
        def row(at, lane='one'):
            return at, ('id',lane,(1,'/a'),'GET'), (lane,200)
        raw = [row(3),row(4,'two'),row(8),row(9),row(250000010),row(250000012)]
        keys = list(stable(raw,{3}))
        self.assertEqual([x is None for x in keys],[True,True,False,True,True,False])
        with self.assertRaises(ValueError):
            list(stable([raw[0],raw[0]],set()))

    def test_alignment(self):
        z = Comparison(16,17,16,17,17,1,1,1)
        cols = prior.columns([z])
        self.assertEqual(list(decode(cols,cols[0],1)),[z])
        for bad in (z._replace(conditional=16),z._replace(hidden=0),z._replace(always=1),
                    z._replace(support=0),z._replace(consensus=1)):
            with self.assertRaises(ValueError):
                list(decode(prior.columns([bad]),cols[0],1))
        with self.assertRaises(ValueError):
            list(decode(cols,cols[1],1))

    def test_correction_is_not_a_positive_prediction(self):
        group = cells()
        z = Comparison(16,17,16,17,17,1)
        add(group,z,1,(True,True,True))
        self.assertEqual(group['conditional']['fixed'],1)
        self.assertEqual(group['conditional']['correct'],0)
        add(group,z,16,(True,False,True))
        self.assertEqual(group['baseline']['correct'],1)
        self.assertEqual(group['baseline']['timely'],0)
        self.assertEqual(group['conditional']['lost'],1)
        self.assertEqual(group['conditional']['gained'],0)
        add(group,z,4,(False,True,True))
        self.assertEqual(group['conditional']['excluded'],1)
        self.assertEqual(group['conditional']['applied_errors'],0)


if __name__=='__main__':
    unittest.main()
