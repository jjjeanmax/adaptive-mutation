import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_denial_union import DenialUnion
from phase_request_ingress import Grant
from phase_request_open_rejoin import Receipt, Rotation
from phase_request_outcome_history import Note


class Tape:
    disabled = False

    def __init__(self):
        self.mask = 1

    def issue(self, event, subtype=None):
        return self.mask

    def finish(self, token, *, authorizations=None, ordinary=None):
        if authorizations:
            self.mask = 4
        elif token == 'p':
            self.mask = 8 if ordinary[0].status is None else 9
        return True


def event(at, token, alias='x', kind=2, notes=()):
    verb = 'GET' if kind == 2 else 'POST'
    receipts = tuple(Seen(n.token, n.after, n.received) for n in notes)
    return at, Call(token, alias, verb, 0, kind), receipts, None, None, notes


def ordinary(obs, token, alias='x'):
    obs.finish(token, ordinary=(Result(token, alias, 200, False), None, 45))


class Tests(unittest.TestCase):
    def setUp(self):
        self.r = Receipt('p', 'x', 'x', 401, 2)
        self.obj = DenialUnion(Tape)
        self.assertEqual(self.obj.issue(event(0, 'a', 'y')), 1)
        ordinary(self.obj,'a','y')
        self.assertEqual(self.obj.issue(event(1, 'p', kind=0)), 1)
        self.obj.finish('p',authorizations=())

    def test_all_possible_masks(self):
        self.assertEqual(self.obj.issue(event(3, 'b'), replies=(self.r,)), 13)
        self.assertEqual(self.obj.shadow.answers, (4,8,9))
        ordinary(self.obj,'b')
        self.assertEqual(self.obj.issue(event(4, 'c','y')), 1)
        ordinary(self.obj,'c','y')
        self.assertEqual(self.obj.issue(event(5, 'd')), 13)

    def test_consensus_after_confirmed_open(self):
        self.assertEqual(self.obj.issue(event(3, 'b',kind=3), replies=(self.r,)), 13)
        self.obj.finish('b',authorizations=(Grant('b','x',0,'z',True),))
        self.assertEqual(self.obj.issue(event(4, 'c','z')), 4)
        self.assertEqual(self.obj.shadow.answers, (4,4,4))

    def test_tied_clock_then_late_receipt(self):
        self.assertEqual(self.obj.issue(event(2,'b'), replies=(self.r,)), 63)
        ordinary(self.obj,'b')
        self.assertEqual(self.obj.issue(event(3,'c'), replies=(self.r,)), 13)
        self.assertEqual(self.obj.branched,3)

    def test_contradiction_after_recovery(self):
        self.assertEqual(self.obj.issue(event(3, 'b'), replies=(self.r,)), 13)
        ordinary(self.obj,'b')
        conflict = Note('p','x','x',2,3,True)
        self.assertEqual(self.obj.issue(event(4,'c',notes=(conflict,))),63)
        self.assertIsNone(self.obj.shadow)

    def test_never_take_inconsistent_projection(self):
        for r in (self.r._replace(token='u'), self.r._replace(before='w'),
                  self.r._replace(after='z'), self.r._replace(received=0),
                  self.r._replace(received=True), self.r._replace(status=403)):
            self.setUp()
            self.assertEqual(self.obj.issue(event(3,'b'), replies=(r,)),63)
            self.assertEqual(self.obj.branched,-1)

    def test_no_claim_from_a_missing_rotation(self):
        self.assertEqual(self.obj.issue(event(3,'b')),63)
        ordinary(self.obj,'b')
        rot = Rotation('p','x','z',0,2)
        self.assertEqual(self.obj.issue(event(4,'c'),replies=(self.r,),rotations=(rot,)),63)
        self.assertIsNone(self.obj.shadow)

    def test_duplicate(self):
        self.assertEqual(self.obj.issue(event(3,'b'),replies=(self.r,self.r)),63)
        self.assertIsNone(self.obj.shadow)

    def test_repeated_loss_stops(self):
        self.assertEqual(self.obj.issue(event(3,'b',kind=0),replies=(self.r,)),13)
        self.obj.finish('b',authorizations=())
        self.assertIsNone(self.obj.shadow)
        self.assertEqual(self.obj.issue(event(4,'c')),63)

    def test_positive_rotation_preserved(self):
        yes = self.r._replace(after='z',status=200)
        rot = Rotation('p','x','z',0,2)
        self.assertEqual(self.obj.issue(event(3,'b','z'),replies=(yes,),rotations=(rot,)),4)
        self.assertEqual(self.obj.branched,-1)

    def test_visible_rejection_preserved(self):
        m = DenialUnion(Tape)
        m.issue(event(1,'p',kind=3))
        m.finish('p',authorizations=())
        self.assertEqual(m.issue(event(3,'b'),replies=(self.r,)),4)
        self.assertEqual(m.branched,-1)

    def test_buffer_keeps_limit(self):
        for i in range(4):
            self.assertEqual(self.obj.issue(event(i+2,str(i))),63)
            ordinary(self.obj,str(i))
        self.assertIsNone(self.obj.shadow)
        self.assertEqual(self.obj.issue(event(7,'e'),replies=(self.r,)),63)


if __name__ == '__main__':
    unittest.main()
