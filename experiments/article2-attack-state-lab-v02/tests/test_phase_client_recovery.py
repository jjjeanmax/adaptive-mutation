import unittest

from phase_client_recovery import Context, PriorResponses, MS


def sample(status=403):
    a = PriorResponses()
    a.before(0)
    a.returned(MS,0,401)
    a.returned(3*MS,2*MS,status)
    return a


class TestClientRecovery(unittest.TestCase):
    def test_only_revise_eligible(self):
        a = sample()
        a.returned(6*MS,4*MS,200)
        c = a.before(7*MS)
        self.assertEqual(c,(3,True,2))
        for b in range(7):
            self.assertEqual(c.revise(b,1,0),1 if b in (0,6) else b)
            self.assertEqual(c.revise(b,1,1),b)
            self.assertEqual(c.revise(b,0,0),b)

    def test_matched_receipt(self):
        a = sample()
        a.before(5*MS)
        a.returned(6*MS,5*MS,200)
        self.assertFalse(a.before(8*MS).unpaired)

    def test_expiry(self):
        a = sample()
        a.returned(6*MS,4*MS,200)
        self.assertEqual(a.before(2000*MS,retain=False).denials,2)
        self.assertEqual(a.before(2001*MS).denials,1)

    def test_conflict_is_not_denial(self):
        a = sample(409)
        a.returned(6*MS,4*MS,200)
        c = a.before(10*MS)
        self.assertEqual(c.revise(0,1,0),0)
        self.assertEqual(c.revise(0,1,0,required=1),1)

    def test_lost_and_latest(self):
        a = sample()
        a.returned(6*MS,4*MS,200)
        a.before(7*MS)
        self.assertFalse(a.before(8*MS).unpaired)

    def test_old_reply(self):
        a = sample()
        with self.assertRaises(ValueError):
            a.returned(4*MS,2*MS,200)
        with self.assertRaises(ValueError):
            a.before(5*MS)

    def test_singleton_price(self):
        c = Context(1,True,0)
        self.assertEqual(c.revise(1,1,0,cautious=True),6)
        self.assertEqual(c.revise(1,1,0),1)

    def test_no_future(self):
        a = sample()
        with self.assertRaises(ValueError):
            a.before(3*MS)
        with self.assertRaises(ValueError):
            Context(2,True,2).revise(True,1,0)
