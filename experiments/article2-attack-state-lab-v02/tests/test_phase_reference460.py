import unittest

from phase_reference460 import (OriginEstimator, References, Line, LOCAL, BRIDGED,
                                UNLINKED, UNKNOWN, ALL)


class TestIssuance(unittest.TestCase):
    def setUp(self):
        self.book = b = References()
        b.issue(3,10,7)
        b.issue(4,10,7)
        b.transfer(3,10,11)
        b.transfer(4,10,12)

    def test_equal_record_different_generation(self):
        b = self.book
        self.assertEqual(b.resolve(3),b.resolve(4))
        self.assertEqual(b.relationship(3,10),LOCAL)
        self.assertEqual(b.relationship(3,11),BRIDGED)
        self.assertEqual(b.relationship(4,11),UNLINKED)
        self.assertEqual(b.relationship(3,12),UNLINKED)
        self.assertEqual(b.relationship(4,12),BRIDGED)
        self.assertEqual(b.relationship(3,11,complete=False),UNKNOWN)
        self.assertEqual(b.relationship(13,11),UNKNOWN)

    def test_invalid_transfer(self):
        b = self.book
        for args in [(3,12,11),(3,10,10),(0,10,11),(3,True,10)]:
            with self.assertRaises(ValueError):
                b.transfer(*args)
        with self.assertRaises(ValueError):
            b.issue(3,20,7)
        self.assertEqual(b.relationship(3,12),UNLINKED)


class TestEstimator(unittest.TestCase):
    def setUp(self):
        rows = [((), 'C', q) for q in (0,0,3,3,4,4,2)]
        rows.append(((('G',200),),'C',1))
        self.model = OriginEstimator(rows,lambda h,op:1)

    def test_reject_invalid_or_pending(self):
        line = Line(self.model)
        with self.assertRaises(ValueError):
            line.issue('G',-1)
        with self.assertRaises(ValueError):
            line.finish(200)
        line.issue('G',LOCAL)
        with self.assertRaises(ValueError):
            line.issue('C',LOCAL)
        with self.assertRaises(ValueError):
            line.finish(1)
        line.finish(200)
        self.assertEqual(line.issue('C',UNLINKED),((1,2,2,3),True,False))

    def test_binary_and_multiclass(self):
        value = self.model.issue((),'C',UNLINKED)
        self.assertEqual(value,((1,24,24,25),True,True))
        self.assertEqual(self.model.issue((),'C',BRIDGED),((1,24,1,25),False,False))
        self.assertEqual(self.model.issue((),'C',LOCAL),((1,1,1,25),False,False))

    def test_unknown_and_no_support(self):
        self.assertEqual(self.model.issue((),'C',UNKNOWN),((1,ALL,ALL,ALL),False,False))
        self.assertEqual(self.model.issue((),'G',UNLINKED),((1,62,62,63),True,False))

    def test_type_check_before_cached_prediction(self):
        self.model.issue((('G',200),),'C',BRIDGED)
        with self.assertRaises(ValueError):
            self.model.issue((('G',200.),),'C',BRIDGED)
