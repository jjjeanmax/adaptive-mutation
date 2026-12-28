import unittest

from phase_request_transfer_refusal import (Monitor, Call, Result, Seen, Change,
    Note, NONE, EXACT, COINCIDENT, INCOMPLETE, alternatives, GAP)


def sample(*, kind=4, status=409, changed=17, delivered=19, service=1, key='a',
           receipt=20, prev=10, ok=False, repeat=False, join=True, rotate=False,
           method='GET', decision=30, wrong='a', omit=False, other=False):
    m = Monitor()
    q = Call('x', 'a', 'POST', 1, 4)
    assert m.issue(10, q, (), (), None) == NONE
    m.close(Result('x', 'b' if rotate else 'a', 200, join))
    first = Seen('x', 'a', prev)
    notes = (Note('x', 'a', 'a', prev, prev, True),)
    q = Call('y', 'a', 'POST', 1, kind)
    assert m.issue(20, q, () if omit else (first,), notes, None) == NONE
    m.close(Result('y', 'a', status, False))
    if other:
        m.issue(23, Call('o', 'a', 'GET', 1, 1), (), (), None)
        m.close(Result('o', 'a', 200, False))
    last = Seen('y', 'a', 20)
    return m.issue(decision, Call('z', key, method, 1, 1), (last,)*(1+repeat),
                   (Note('y', wrong, 'a', 20, receipt, ok),),
                   Change(service, changed, delivered) if changed else None)


class TestTransferRefusal(unittest.TestCase):
    def test_isolate_ties_and_missing(self):
        self.assertEqual(sample(), EXACT)
        self.assertEqual(sample(changed=20, delivered=20), COINCIDENT)
        self.assertEqual(sample(kind=0, status=None), INCOMPLETE)
        self.assertEqual(sample(status=None, changed=20, delivered=20), NONE)

    def test_abstain(self):
        for bad in [dict(service=0), dict(changed=0), dict(changed=10),
                    dict(changed=21, delivered=22), dict(delivered=30),
                    dict(delivered=16), dict(receipt=30), dict(receipt=19),
                    dict(key='b'), dict(ok=True), dict(status=401), dict(kind=3),
                    dict(repeat=True), dict(join=False), dict(rotate=True),
                    dict(method='POST'), dict(wrong='b'), dict(omit=True),
                    dict(prev=17), dict(other=True), dict(decision=21+GAP),
                    dict(decision=21+2*GAP)]:
            with self.subTest(bad=bad):
                self.assertEqual(sample(**bad), NONE)
        self.assertEqual(sample(decision=20+GAP), EXACT)

    def test_never_infer_over_normal_and_do_not_create_q1(self):
        for flag in range(4):
            for mask in range(1, 64):
                if mask & 1 or not mask & 2 or mask == 2 or flag == NONE:
                    self.assertEqual(alternatives(mask, flag), (mask,)*5)
        self.assertEqual(alternatives(34, EXACT), (34, 2, 2, 2, 3))
        self.assertEqual(alternatives(10, COINCIDENT), (10, 10, 2, 10, 10))
        self.assertEqual(alternatives(34, INCOMPLETE), (34, 34, 34, 2, 34))
        for bad in (True, 0, 64):
            with self.assertRaises(ValueError):
                alternatives(bad, EXACT)

    def test_stream(self):
        m = Monitor()
        q = Call('x', 'a', 'GET', 1, 2)
        m.issue(3, q, (), (), None)
        with self.assertRaises(ValueError):
            m.issue(4, q, (), (), None)
        with self.assertRaises(ValueError):
            m.close(Result('o', 'a', 200, False))
        m.close(Result('x', 'a', 200, False))
        with self.assertRaises(ValueError):
            m.issue(2, q, (), (), None)
        with self.assertRaises(ValueError):
            m.issue(4, q, (), (), None)

    def test_neighbor_no_contamination(self):
        m = Monitor()
        for key in ('a', 'b'):
            m.issue(10, Call(key+'x', key, 'POST', 1, 4), (), (), None)
            m.close(Result(key+'x', key, 200, True))
        m.issue(20, Call('ay','a','POST',1,4), (Seen('bx','b',10),),
                (Note('bx','b','b',10,10,True),), None)
        m.close(Result('ay','a',409,False))
        self.assertEqual(m.issue(30, Call('z','a','GET',1,1),
                         (Seen('ay','a',20),), (Note('ay','a','a',20,20,False),),
                         Change(1,15,15)), NONE)
