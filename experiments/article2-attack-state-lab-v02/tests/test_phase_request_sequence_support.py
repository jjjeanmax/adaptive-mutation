import unittest
from phase_request_worker_history import Call, Result, Seen
import phase_request_sequence_support as s


def request(n, key='a', kind=2, site=0):
    return Call(str(n),key,'POST' if kind in (3,4) else 'GET',site,kind)


class TestSequences(unittest.TestCase):
    def setUp(self):
        self.h = s.History()
        self.h.issue(0,request(0),())
        self.h.close(Result('0','a',200,False))
        self.ack = Seen('0','a',1)

    def test_scoped(self):
        self.assertEqual(self.h.issue(2,request(1,'b'),(self.ack,))[2],'C')
        self.h.close(Result('1','b',404,False))
        self.assertEqual(self.h.issue(3,request(2),())[2],'C+C')

    def test_tied_receipt(self):
        self.assertEqual(self.h.issue(1,request(1),(self.ack,))[2],'C')

    def test_tied_requests(self):
        self.assertEqual(self.h.issue(0,request(1),())[2],'C')
        self.h.close(Result('1','a',200,False))
        self.assertEqual(self.h.issue(2,request(2),(Seen('1','a',1),))[2],'C')

    def test_missing(self):
        self.assertEqual(self.h.issue(2,request(1,kind=0),(self.ack,),'H')[2],'C+?')
        self.h.close(Result('1','a',None,False))
        self.assertEqual(self.h.issue(4,request(2),(Seen('1','a',3),))[2],'C')

    def test_change(self):
        self.assertEqual(self.h.issue(2,request(1),(self.ack,),changed=True)[2],'C')

    def test_wrong_service(self):
        self.assertEqual(self.h.issue(2,request(1,site=1),(self.ack,))[2],'C')

    def test_wrong_token(self):
        self.assertEqual(self.h.issue(2,request(1),(Seen('b','a',1),))[2],'C')

    def test_at_window(self):
        self.assertEqual(self.h.issue(s.WINDOW,request(1,kind=4),(self.ack,),'J'),
                         ('J','C+F','C+J'))

    def test_expired(self):
        self.assertEqual(self.h.issue(s.WINDOW+1,request(1),(self.ack,))[2],'C')

    def test_open(self):
        self.h.issue(2,request(1,kind=3),(self.ack,))
        self.h.close(Result('1','b',200,False))
        self.assertEqual(self.h.issue(4,request(2,'b'),(Seen('1','b',3),))[2],'O+C')

    def test_failure_retained(self):
        self.h.issue(2,request(1,kind=6),(self.ack,))
        self.h.close(Result('1','a',404,False))
        self.assertEqual(self.h.issue(4,request(2),(Seen('1','a',3),))[2],'C+X!C')

    def test_no_outcome_leak(self):
        self.h.issue(2,request(1),(self.ack,))
        with self.assertRaises(ValueError):
            self.h.issue(3,request(2),())
        with self.assertRaises(ValueError):
            self.h.close(Result('2','a',200,False))

    def test_depth(self):
        self.assertEqual(s.extend('D+X!O-C+','R',403),'X!O-C+R-')

    def test_abstain(self):
        model = {v:{'C':(9,1),'C+C':(8,8),'C+C+C':(8,8)} for v in s.VIEWS}
        def refine(base,prior,now='C'):
            return s.estimates(model,base,s.signatures(prior,now))[0][11]
        self.assertEqual(refine(9,'C+'),9)
        self.assertEqual(refine(9,'C+C+'),8)
        self.assertEqual(refine(9,'O+C+C+'),9)
        self.assertEqual(refine(9,'C+C+','?'),9)
        self.assertEqual(refine(63,'C+C+'),63)
        self.assertEqual(refine(1,'C+C+'),9)


if __name__ == '__main__':
    unittest.main()
