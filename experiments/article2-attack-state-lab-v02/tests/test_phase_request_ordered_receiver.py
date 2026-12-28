"""Receipt scope, delayed result and serialization tests."""
import unittest
from phase_request_ordered_receiver import Request, Finish, Receiver, ALL


class Probe:
    def issue(self,options,*args):
        history, = next(iter(options))
        return (1<<len(history),)*12


def opening(receiver, token='q', before='a', after='b', tick=1, mark=200):
    req = Request(token,before,'POST',0,3)
    ticket = receiver.begin(tick,req)
    if not receiver.accept(ticket):
        raise AssertionError('opening')
    return receiver.close(ticket,Finish(token,after,mark))


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.q = Request('read','b','GET',0,2)

    def test_strictly_local_proof(self):
        a,b = Receiver(Probe()),Receiver(Probe())
        proof = opening(a)
        other = opening(b)
        self.assertEqual(proof,other)
        self.assertIsNot(proof,other)
        first = a.begin(1,self.q,proof=proof)
        second = b.begin(1,self.q,proof=proof)
        self.assertTrue(first.linked)
        self.assertFalse(second.linked)
        self.assertEqual(first.results[:4],second.results[:4])
        self.assertEqual(second.results[4:8],second.results[:4])
        self.assertEqual(first.results[4:8],(2,)*4)
        self.assertLess(proof[1],first.order)

    def test_new_tick_and_late_receipt(self):
        r = Receiver(Probe())
        proof = opening(r)
        t = r.begin(2,self.q,proof=proof)
        self.assertFalse(t.linked)
        self.assertEqual(t.results,(2,)*12)

    def test_creation_prefix_only(self):
        r = Receiver(Probe())
        proof = opening(r)
        opening(r,'next','b','b')
        t = r.begin(1,self.q,proof=proof)
        self.assertTrue(t.linked)
        self.assertEqual(t.results[4:8],(2,)*4)
        self.assertEqual(t.results[8:],(4,)*4)

    def test_wrong_key_never_admitted(self):
        r = Receiver(Probe())
        proof = opening(r)
        opening(r,'next','x','y')
        query = self.q._replace(before='y')
        self.assertFalse(r.begin(1,query,proof=proof).linked)

    def test_one_open_request_and_one_acceptance(self):
        for fault in ('overlap','duplicate','other','premature','wrong'):
            r = Receiver(Probe())
            t = r.begin(1,self.q)
            if fault=='overlap':
                r.begin(1,self.q)
            if fault=='duplicate':
                self.assertTrue(r.accept(t))
                self.assertFalse(r.accept(t))
            if fault=='other':
                self.assertFalse(r.accept(t._replace(order=t.order)))
            if fault=='premature':
                r.close(t,Finish('read','c',200))
            if fault=='wrong':
                r.accept(t)
                r.close(t,Finish('other','c',200))
            self.assertTrue(r.broken)
            self.assertEqual(r.begin(2,self.q).results,(ALL,)*12)

    def test_retirement_and_contamination(self):
        r = Receiver(Probe())
        p = opening(r)
        q = self.q._replace(before='a')
        self.assertFalse(r.begin(2,q,proof=p).linked)
        self.assertTrue(r.broken)

    def test_backwards(self):
        r = Receiver(Probe())
        p = opening(r)
        self.assertEqual(r.begin(0,self.q,proof=p).results,(ALL,)*12)
        self.assertTrue(r.broken)
