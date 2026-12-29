import unittest

from phase_request_arrival import Call, Result
from phase_request_open_rejoin import Receipt, Rotation, Rejoin, report


class Tape:
    disabled = False

    def issue(self, event, subtype=None):
        return 2

    def finish(self, token, *, authorizations=None, ordinary=None):
        return True


def query(at,token='a',before='x'):
    return at,Call(token,before,'GET',5,2),(),None,None,()


class Tests(unittest.TestCase):
    def setUp(self):
        self.q = Call('t','old','POST',5,3)
        self.r = Receipt('t','old','x',200,3)
        self.s = Rotation('t','old','x',5,1)
        self.m = Rejoin(Tape)
        self.assertEqual(self.m.issue((2,self.q,(),None,None,())),2)
        self.m.finish('t',authorizations=())

    def act(self,i):
        t = str(i)
        mask = self.m.issue(query(i,t))
        self.m.finish(t,ordinary=(Result(t,'x',200,False),None,2))
        return mask

    def test_strict_clock(self):
        for at in range(4):
            self.assertIsNone(report(self.q,2,at,(self.r,),(self.s,)))
        self.assertTrue(report(self.q,2,4,(self.r,),(self.s,)).granted)

    def test_conflicts(self):
        for z in (self.s._replace(token='b'),self.s._replace(before='y'),
                  self.s._replace(after='z'),self.s._replace(service=True),
                  self.s._replace(service=6),self.s._replace(received=4)):
            self.assertIsNone(report(self.q,2,4,(self.r,),(z,)))

    def test_duplicate(self):
        for rr,ss in [((self.r,)*2,(self.s,)),((self.r,),(self.s,)*2),
                      ((),(self.s,)),((self.r,),()),((self.r._replace(status=403),),(self.s,))]:
            self.assertIsNone(report(self.q,2,4,rr,ss))

    def test_lost_type(self):
        q = self.q._replace(kind=0)
        self.assertIsNone(report(q,2,4,(self.r,),(self.s,)))
        self.assertTrue(report(q,2,4,(self.r,),(self.s,),allow_missing_kind=True).granted)

    def test_explicit_rejection(self):
        r = self.r._replace(after='old',status=401)
        self.assertFalse(report(self.q,2,4,(r,),()).granted)
        self.assertIsNone(report(self.q,2,4,(r,),(self.s,)))
        self.assertIsNone(report(self.q._replace(kind=0),2,4,(r,),(),allow_missing_kind=True))
        self.assertIsNone(report(self.q,2,4,(self.r._replace(status=401),),()))

    def test_rejoin(self):
        self.assertEqual(self.m.issue(query(4),replies=(self.r,),rotations=(self.s,)),2)
        self.assertEqual(self.m.rejoined,1)

    def test_late(self):
        self.assertEqual([self.act(k) for k in (3,4,5)],[63]*3)
        self.assertEqual(self.m.issue(query(6),replies=(self.r,),rotations=(self.s,)),2)
        self.assertEqual(self.m.rejoined,4)

    def test_too_late(self):
        self.assertEqual([self.act(k) for k in (3,4,5,6)],[63]*4)
        self.assertEqual(self.m.issue(query(7),replies=(self.r,),rotations=(self.s,)),63)
        self.assertEqual(self.m.rejoined,-1)

    def test_duplicate_snapshot(self):
        self.assertEqual(self.m.issue(query(4),replies=(self.r,)*2,rotations=(self.s,)),63)
        self.assertIsNone(self.m.shadow)

    def test_second_gap(self):
        self.assertEqual(self.m.issue((4,self.q._replace(token='two'),(),None,None,())),63)
        self.m.finish('two',authorizations=())
        self.assertIsNone(self.m.shadow)

    def test_unmatched(self):
        self.m.issue(query(4))
        self.m.finish('bogus',ordinary=(Result('a','x',200,False),None,1))
        self.assertTrue(self.m.fallback.stop_all)
        self.assertIsNone(self.m.shadow)


if __name__=='__main__':
    unittest.main()
