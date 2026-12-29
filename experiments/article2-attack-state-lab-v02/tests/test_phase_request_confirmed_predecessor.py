import unittest

from phase_request_confirmed_predecessor import Continuity
from phase_request_opening_ledger import Authorization, Receipt

A = Authorization('open','old','new','s',4,True)
R = Receipt('open','old','new',6,7,True)
P = Receipt('prev','old','old',3,3,True)


class TestPredecessor(unittest.TestCase):
    def make(self, notes=(P,A,R), start=2, ties=False):
        x = Continuity(allow_ties=ties)
        self.assertIsNone(x.issue(start,'s','old','prev'))
        for e in notes:
            x.register(e)
        return x

    def test_once(self):
        x = self.make()
        self.assertEqual(x.issue(8,'s','new','q'),(A,R))
        self.assertIsNone(x.issue(9,'s','new','again'))
        with self.assertRaises(ValueError):
            x.issue(10,'s','old','stale')

    def test_observed_denial(self):
        x = self.make((P._replace(ok=False),A,R))
        self.assertEqual(x.issue(8,'s','new','q'),(A,R))

    def test_ambiguity(self):
        alt = A._replace(token='alt',after='other')
        for messages in ((P,P,A,R),(P,A,alt,R),(P,A,A,R),(P,A,R,R)):
            self.assertIsNone(self.make(messages).issue(8,'s','new','q'))

    def test_required(self):
        for notes in ((A,R),(P,R),(P,A),(P,A._replace(ok=False),R),
                      (P._replace(before='x'),A,R),(P._replace(after='x'),A,R),
                      (P._replace(stamp=1),A,R),(P,A,R._replace(ok=False))):
            self.assertIsNone(self.make(notes).issue(8,'s','new','q'))

    def test_latest_only(self):
        x = self.make((P,))
        x.issue(3,'s','old','unobserved')
        x.register(A)
        x.register(R)
        self.assertIsNone(x.issue(8,'s','new','q'))

    def test_tie(self):
        notes = A,P._replace(stamp=5,received=5),R
        self.assertIsNone(self.make(notes,4).issue(8,'s','new','q'))
        self.assertEqual(self.make(notes,4,True).issue(8,'s','new','q'),(A,R))

    def test_no_late_join(self):
        x = self.make((P,A))
        self.assertIsNone(x.issue(7,'s','new','q'))
        x.register(R)
        self.assertIsNone(x.issue(8,'s','new','q2'))
        self.assertIsNone(self.make().issue(7,'s','new','q'))

    def test_gap(self):
        x = self.make((P,))
        x.discontinuity(4)
        x.register(A)
        x.register(R)
        self.assertIsNone(x.issue(8,'s','new','q'))

    def test_same_service(self):
        self.assertIsNone(self.make().issue(8,'other','new','q'))

    def test_bad_arguments(self):
        with self.assertRaises(ValueError):
            Continuity(allow_ties=1)
        with self.assertRaises(ValueError):
            self.make().issue(8,'s','new','')
