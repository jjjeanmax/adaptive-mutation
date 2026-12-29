"""Synthetic, synchronous checks. No study data or network."""
import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_ingress import Grant
from phase_request_epoch_quarantine import Isolated
from phase_request_outcome_history import Note


class Tape:
    disabled = False

    def __init__(self):
        self.events = []

    def issue(self, event, subtype=None):
        self.events.append(event)
        return 2

    def finish(self, token, *, authorizations=None, ordinary=None):
        return True


def event(t, before, token, *notes, notice=None, kind=3):
    receipts = tuple(Seen(n.token,n.after,n.received) for n in notes)
    return t,Call(token,before,'POST' if kind==3 else 'GET',0,kind),receipts,notice,None,notes


def proof(obs, token, before, after):
    return obs.finish(token,authorizations=(Grant(token,before,0,after,before!=after),))


def ordinary(obs, token, before):
    return obs.finish(token,ordinary=(Result(token,before,200,False),None,48))


class TestIsolated(unittest.TestCase):
    def setUp(self):
        self.m = Isolated(Tape)
        self.assertEqual(self.m.issue(event(1,'a','one')),2)
        self.assertTrue(proof(self.m,'one','a','x'))
        self.good = self.m.active['x']
        self.assertEqual(self.m.issue(event(2,'b','two')),2)

    def loss(self):
        self.assertFalse(self.m.finish('two',authorizations=()))
        self.assertFalse(self.m.stop_all)
        self.assertEqual(set(self.m.active),{'x'})

    def test_normal(self):
        self.assertTrue(proof(self.m,'two','b','y'))
        self.assertEqual(self.m.issue(event(4,'x','three')),2)
        self.assertTrue(proof(self.m,'three','x','z'))
        self.assertIs(self.good,self.m.active['z'])
        self.assertEqual(self.m.issue(event(5,'y','four')),2)
        self.assertTrue(proof(self.m,'four','y','y'))

    def test_unrelated_first_key_not_admitted(self):
        q = Isolated(Tape)
        self.assertEqual(q.issue(event(1,'a','t')),2)
        self.assertFalse(q.finish('t',authorizations=()))
        self.assertEqual(q.issue(event(2,'b','u')),63)
        self.assertFalse(proof(q,'u','b','c'))
        self.assertFalse(q.active)
        self.assertFalse(q.stop_all)

    def test_quarantine_and_rotation(self):
        self.loss()
        for i,k in enumerate(('b','other','z','other'),3):
            token = 'r'+str(i)
            self.assertEqual(self.m.issue(event(i,k,token,kind=2)),63)
            self.assertFalse(ordinary(self.m,token,k))
            self.assertNotIn(token,self.m.owner)
            self.assertNotIn(k,self.m.active)
        self.assertEqual(self.m.issue(event(8,'x','new')),2)
        self.assertTrue(proof(self.m,'new','x','live'))
        self.assertEqual(self.m.issue(event(9,'live','more')),2)
        self.assertTrue(proof(self.m,'more','live','next'))
        self.assertIs(self.good,self.m.active['next'])
        self.assertEqual(len(self.good.events),3)
        self.assertEqual(self.m.skipped,4)

    def test_unbound_rotation_never_assigns(self):
        self.loss()
        self.assertEqual(self.m.issue(event(3,'u','bad')),63)
        self.assertFalse(proof(self.m,'bad','u','new'))
        self.assertEqual(self.m.issue(event(4,'new','again')),63)
        self.assertFalse(proof(self.m,'again','new','new'))
        self.assertFalse(self.m.stop_all)
        self.assertEqual(set(self.m.active),{'x'})

    def test_healthy_mail_received_on_quarantine(self):
        self.loss()
        note = Note('one','a','x',1,3,True)
        self.assertEqual(self.m.issue(event(4,'fresh','u',note,notice=(1,3),kind=2)),63)
        self.assertFalse(ordinary(self.m,'u','fresh'))
        self.assertEqual(self.m.issue(event(5,'x','v')),2)
        self.assertEqual(self.good.events[-1][2:],((Seen('one','x',3),),(1,3),None,(note,)))
        self.assertEqual(self.m.taken,self.m.incoming)

    def test_delayed_quarantine_notes(self):
        self.loss()
        self.m.issue(event(3,'y','z',kind=2))
        self.assertFalse(ordinary(self.m,'z','y'))
        notes = (Note('two','b','y',2,4,True),Note('z','y','y',3,4,True))
        self.assertEqual(self.m.issue(event(5,'x','w',*notes)),2)
        self.assertEqual(self.good.events[-1][2],())
        self.assertEqual(self.m.discarded,2)
        self.assertEqual(set(self.m.active),{'x'})

    def test_delayed_note_after_live_rotation(self):
        self.loss()
        self.m.issue(event(3,'x','r'))
        self.assertTrue(proof(self.m,'r','x','next'))
        old = Note('one','a','x',1,4,True)
        self.assertEqual(self.m.issue(event(5,'next','s',old)),2)
        self.assertEqual(self.good.events[-1][-1],(old,))
        self.assertNotIn('x',self.m.active)

    def test_reserve_after_late_receipt(self):
        self.loss()
        note = Note('two','b','u',2,3,True)
        self.assertEqual(self.m.issue(event(4,'x','r',note)),2)
        self.assertNotIn('u',self.m.active)
        self.assertFalse(proof(self.m,'r','x','u'))
        self.assertTrue(self.m.stop_all)

    def test_conflicting_receipts(self):
        variants = (Note('two','b','x',2,3,True),Note('two','b','a',2,3,True),
                    Note('one','bad','x',1,3,True),Note('one','a','bad',1,3,True),
                    Note('one','a','x',1,3,False),Note('one','a','x',1,4,True),
                    Note('missing','b','c',1,2,True),Note('two','b','y',1,2,True))
        for note in variants:
            with self.subTest(note=note):
                self.setUp()
                self.loss()
                self.assertEqual(self.m.issue(event(4,'x','r',note)),63)
                self.assertTrue(self.m.stop_all)

    def test_duplicate_note(self):
        self.loss()
        note = Note('two','b','u',2,3,True)
        self.assertEqual(self.m.issue(event(4,'x','r',note,note)),63)
        self.assertTrue(self.m.stop_all)

    def test_collision_from_unknown(self):
        self.loss()
        self.assertEqual(self.m.issue(event(3,'u','r')),63)
        self.assertFalse(proof(self.m,'r','u','x'))
        self.assertTrue(self.m.stop_all)

    def test_collision_from_trusted(self):
        self.loss()
        self.m.issue(event(3,'u','r',kind=2))
        self.assertFalse(ordinary(self.m,'r','u'))
        self.assertEqual(self.m.issue(event(4,'x','z')),2)
        self.assertFalse(proof(self.m,'z','x','u'))
        self.assertTrue(self.m.stop_all)

    def test_repeated_tombstone(self):
        self.loss()
        self.assertEqual(self.m.issue(event(4,'a','r')),63)
        self.assertTrue(self.m.stop_all)

    def test_repeated_request(self):
        self.loss()
        self.m.issue(event(3,'u','z',kind=2))
        self.assertFalse(ordinary(self.m,'z','u'))
        self.assertEqual(self.m.issue(event(5,'x','z')),63)
        self.assertTrue(self.m.stop_all)

    def test_ambiguous_proof(self):
        grant = Grant('two','b',0,'new',True)
        self.assertFalse(self.m.finish('two',authorizations=(grant,grant)))
        self.assertTrue(self.m.stop_all)

    def test_false_ordinary_rotation(self):
        self.loss()
        self.m.issue(event(3,'u','z',kind=2))
        self.assertFalse(ordinary(self.m,'z','x'))
        self.assertTrue(self.m.stop_all)

    def test_still_two_known_lanes(self):
        self.assertTrue(proof(self.m,'two','b','y'))
        self.assertEqual(self.m.issue(event(4,'other','r')),63)
        self.assertTrue(self.m.stop_all)


if __name__ == '__main__':
    unittest.main()
