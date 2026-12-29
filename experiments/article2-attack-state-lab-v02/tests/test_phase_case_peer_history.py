from fractions import Fraction
from itertools import product
import unittest

from phase_case_peer_history import PeerHistory, pool

A, B, C = ('ip', 'a'), ('url', 'a'), ('file', 'c')


class PeerTests(unittest.TestCase):
    def test_vote_intervals(self):
        for n, pos, neg in product(range(1,8), range(6), range(6)):
            for h in range(n+1):
                vals = [Fraction((pos-i)*n+2*h, (2+pos+neg-i-j)*n)
                        for i,j in [(0,0), (1,0), (0,1)] if pos>=i and neg>=j]
                self.assertEqual(Fraction(*pool(h,n,pos,neg)[:2]), vals[0])
                answer = min(max(vals), max(min(vals), Fraction(1,2)))
                self.assertEqual(Fraction(*pool(h,n,pos,neg,True)[:2]), answer)

    def test_no_self_even_when_same_case_signature(self):
        book = PeerHistory()
        book.add(1, 's', (A,), True, 10)
        self.assertEqual(book.forecast(1,'s',(A,),11)[1], (4,6,0,0))

    def test_single_vote_across_types_and_duplicates(self):
        book = PeerHistory()
        for i in range(12):
            book.add(2, 's', (A, C, A), True, i)
        self.assertEqual(book.forecast(1,'t',(A,C),12)[1], (4,6,1,1))

    def test_conflict_per_channel_and_across_channels(self):
        book = PeerHistory()
        book.add(2, 's', (A,), True, 12)
        book.add(2, 't', (B,), False, 12)
        rows = book.forecast(1, 'u', (A,B), 13)
        self.assertEqual([x[-1] for x in rows], [0,0,-1,1,0,0])
        book.add(2, 's', (A,), False, 13)
        self.assertEqual(book.forecast(1,'u',(A,),14)[1][2], 0)

    def test_namespace_and_missing(self):
        book = PeerHistory()
        book.add(2,'s',(A,), False, 1)
        for group in ((B,), (C,), ()):
            rows = book.forecast(1,'v',group,5)
            self.assertTrue(all(x[2] == 0 and x[0]*2 == x[1] for x in rows))

    def test_strict_clock(self):
        book = PeerHistory()
        book.add(2,'s',(A,),True,50)
        for t in (50,49,False):
            with self.assertRaises(ValueError):
                book.forecast(1,'s',(A,),t)
        book.forecast(1,'s',(A,),51)
        with self.assertRaises(ValueError):
            book.add(3,'s',(A,),True,50)

    def test_invalid_key(self):
        for keys in ((('ip',''),), (('user','id'),), (False,), [A]):
            with self.assertRaises(ValueError):
                PeerHistory().add(2, 's', keys, True, 1)

    def test_balanced_prior_with_conflicting_orgs(self):
        book = PeerHistory()
        for i in range(8):
            book.add(i,'s',(C,),bool(i%2),1)
        self.assertEqual(book.forecast(9,'s',(C,),2)[1], (50,100,8,0))
