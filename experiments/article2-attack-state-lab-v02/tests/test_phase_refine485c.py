import unittest

from phase_refine485c import Evidence, METHODS, Refiner


class RefinementTests(unittest.TestCase):
    def setUp(self):
        self.x = ('C',('G',200),(3,2,2))
        self.e = Evidence()

    def add(self,source='r04',truth=1):
        self.e.add(source,1,*self.x,truth)

    def test_duplicates_do_not_count_as_replication(self):
        self.add()
        self.add()
        self.assertEqual(self.e.freeze().choose(*self.x),(3,2,3,3,3,3))

    def test_two_sources_and_conflict(self):
        self.add()
        self.add('r05')
        saved = self.e.freeze()
        self.assertEqual(saved.choose(*self.x),(3,2,2,2,2,2))
        self.add(truth=0)
        self.assertEqual(self.e.freeze().choose(*self.x),(3,2,3,3,3,3))
        self.assertEqual(saved.choose(*self.x)[2],2)

    def test_prediction_independent_suffix(self):
        self.add()
        self.add('r05')
        pick = self.e.freeze().choose
        self.assertEqual(pick('C',('G',200),(3,1,2)),(3,3,3,2,3,2))
        self.assertEqual(pick('C',(None,None),(3,1,2)),(3,3,3,2,3,3))
        self.assertEqual(pick('G',('G',200),(3,1,2)),(3,)*len(METHODS))

    def test_old_singletons_immutable_and_no_new_bits(self):
        pick = self.e.freeze().choose
        for b in range(1,64):
            for p in (1,2,4,8,16,32,63):
                out = pick('G',(None,None),(b,p,p))
                self.assertTrue(all(x==b or (b&x==x and x.bit_count()==1) for x in out))
                if b.bit_count()==1:
                    self.assertEqual(out,(b,)*len(METHODS))

    def test_invalid_key_or_proposal(self):
        bad = Refiner(({(3,'C',2,2):4},{},{},{}))
        with self.assertRaises(ValueError):
            bad.choose(*self.x)
        for args in (('C',(None,401),(3,1,2)), ('C',('C',False),(3,1,2)),
                     ('C',('C',None),(3,True,2)), ('Z',(None,None),(3,1,2))):
            with self.assertRaises(ValueError):
                self.e.freeze().choose(*args)

    def test_truth_outside_candidate_rejected(self):
        self.add(truth=2)
        self.add('r05',2)
        self.assertEqual(self.e.freeze().choose(*self.x),(3,2,3,3,3,3))
