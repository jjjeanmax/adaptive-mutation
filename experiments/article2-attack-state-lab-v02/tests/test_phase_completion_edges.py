import unittest

from phase_completion_edges import EMPTY, Hint, Tail


def opened(fail=401):
    model = Tail()
    model.response("G",200,10,20)
    model.response("O",fail,25,30)
    model.response("O",200,40,50)
    model.wait(60)
    model.resume(70)
    return model


def next_one(m, i, pair=False, status=200, delta=10000):
    t = i * delta
    if pair:
        m.response("H",200,t,t+1)
        m.response("J",status,t+2,t+3)
    else:
        m.response("C",status,t,t+1)
    result = m.wait(t+4)
    m.resume(t+5)
    return result


class TestTail(unittest.TestCase):
    def test_only_fifth(self):
        m = opened()
        for i in range(1,5):
            self.assertEqual(next_one(m,i),EMPTY)
        self.assertEqual(next_one(m,5),Hint(16,16))
        self.assertEqual(next_one(m,6),EMPTY)
        for i in range(7,11):
            self.assertEqual(next_one(m,i,True),EMPTY)
        self.assertEqual(next_one(m,11,True),Hint(32,32))
        self.assertEqual(next_one(m,12,True),EMPTY)

    def test_requires_time(self):
        m = opened()
        self.assertEqual([next_one(m,i,delta=100) for i in range(1,6)],
                         [EMPTY]*4+[Hint(16,None)])
        self.assertEqual(next_one(m,6),EMPTY)
        self.assertEqual(next_one(m,7),Hint(None,16))
        self.assertEqual(next_one(m,8),EMPTY)

    def test_gap_in_response_stream(self):
        for m in (opened(), opened(None), Tail()):
            for i in range(1,9):
                self.assertEqual(next_one(m,i,status=None if i==3 else 200),EMPTY)

    def test_stale_clock(self):
        m = opened()
        m.resume(25)
        for i in range(1,7):
            self.assertEqual(next_one(m,i),EMPTY)

    def test_requires_complete_pair(self):
        m = opened()
        for i in range(1,4):
            next_one(m,i)
        m.response("H",200,40000,40001)
        m.wait(40002)
        m.resume(40003)
        for i in range(5,12):
            self.assertEqual(next_one(m,i,True),EMPTY)

    def test_no_assumption_after_rejection(self):
        for status in (0,401,409,503):
            m = opened()
            for i in range(1,7):
                self.assertEqual(next_one(m,i,status=status if i==3 else 200),EMPTY)
