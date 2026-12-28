"""Changed start, service prefix and block order."""
from unittest import TestCase

import control274d as c


class Start(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.setup=c.c.model()

    def cases(self,prefix,**opts):
        return [v for _,_,v in c.trial(self.setup,(0,3),16,0,2,4,prefix,**opts)]

    def test_requires_verified_start(self):
        for v in self.cases('plain',attest=False):
            self.assertEqual(v[:-1],(v.original,)*6)
        for value in (1,0,'true',None):
            self.assertFalse(c.StartedPair(*self.setup,start_verified=value).start_verified)

    def test_unequal_openings(self):
        rows=self.cases('plain')
        self.assertTrue(any(x.known!=x.original for x in rows))
        self.assertTrue(all(x.known==x.first_cycle and x.known&1 for x in rows))
        self.assertTrue(all(x.prior==x.original for x in rows))

    def test_clipped_prefix(self):
        self.assertEqual(self.cases('plain'),self.cases('description',truncate=True))
        self.assertNotEqual(self.cases('plain'),self.cases('description'))
        self.assertTrue(all(v.known==v.original for v in self.cases('description',truncate=True,attest=False)))

    def test_repeated_cycle(self):
        for row in self.cases('repeat'):
            self.assertEqual(row.first_cycle,row.original)

    def test_missing_data_does_not_remove_candidates(self):
        from unittest.mock import patch
        for mode in c.prev.CASES:
            with patch.object(c.prev,'ConfirmedPair',c.partial(c.StartedPair,start_verified=True)):
                rows=list(c.prev.trace(self.setup,(3,1),16,1,True,40,mode))
            for _,_,row in rows:
                for v in row[:-1]:
                    self.assertEqual(v&row.original,row.original)
