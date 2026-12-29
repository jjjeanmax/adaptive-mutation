"""Passive deterministic observers, no archive or service dependencies."""
import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_deferred_union import DeferredUnion, MAX_PREFIX
from phase_request_denial_union import DenialUnion
from phase_request_ingress import Grant
from phase_request_open_rejoin import Receipt, Rotation
from phase_request_opening_scope import Change
from phase_request_outcome_history import Note


def call(at, token, alias='x', kind=2, *, notes=(), notice=None, change=None):
    method = 'POST' if kind in (0, 3, 4) else 'GET'
    seen = tuple(Seen(n.token, n.after, n.received) for n in notes)
    return at, Call(token, alias, method, 0, kind), seen, notice, change, notes


def ordinary(token, alias='x'):
    return (Result(token, alias, 200, False), None, 45)


class Tape:
    """Remember all records, including times, delayed notes, types and closes."""
    disabled = False

    def __init__(self):
        self.items = []
        self.mask = 1

    def issue(self, event, *, subtype=None):
        self.items.append((event, subtype))
        return self.mask

    def finish(self, token, *, authorizations=None, ordinary=None):
        self.items.append((token, authorizations, ordinary))
        if token == 'p':
            if authorizations:
                self.mask = 4
            else:
                self.mask = 8 if ordinary[0].status is None else 16
        return True


class Tests(unittest.TestCase):
    def setUp(self):
        self.created = []
        self.no = Receipt('p', 'x', 'x', 401, 13)
        self.yes = Receipt('p', 'x', 'z', 200, 13)
        self.rotation = Rotation('p', 'x', 'z', 0, 11)

    def factory(self):
        lane = Tape()
        self.created.append(lane)
        return lane

    @staticmethod
    def prefix(obj):
        obj.issue(call(0, 'a', alias='y'))
        obj.finish('a', ordinary=ordinary('a', 'y'))
        late = Note('a', 'y', 'y', 2, 4, True)
        obj.issue(call(5, 'h', kind=4, notes=(late,)), subtype='H')
        obj.finish('h', ordinary=ordinary('h'))
        obj.issue(call(6, 'o', alias='y', kind=3))
        obj.finish('o', authorizations=(Grant('o','y',0,'v',True),))
        obj.issue(call(9, 'u', alias='v', notice=(7,8), change=Change(0,7,8)))
        obj.finish('u', ordinary=ordinary('u','v'))

    @staticmethod
    def gap(obj, kind=0):
        obj.issue(call(12, 'p', kind=kind))
        obj.finish('p', authorizations=())

    def test_exact_prefix_wait_and_all_later_answers(self):
        d = DeferredUnion(self.factory, prefix_limit=4)
        eager = DenialUnion(Tape)
        for obj in (d, eager):
            self.prefix(obj)
            self.gap(obj)
            self.assertEqual(obj.issue(call(13,'w'), replies=(self.no,)), 63)
            obj.finish('w',ordinary=ordinary('w'))
        # No additional lanes created for a tied response.
        self.assertEqual(len(self.created), 4)
        later = Note('p','x','x',13,14,False)
        for obj in (d, eager):
            self.assertEqual(obj.issue(call(15,'r',notes=(later,)),replies=(self.no,)), 28)
            self.assertEqual(obj.shadow.answers, (4,8,16))
            obj.finish('r',ordinary=ordinary('r'))
            self.assertEqual(obj.issue(call(16,'s','v')), 1)
            obj.finish('s',ordinary=ordinary('s','v'))
            self.assertEqual(obj.issue(call(17,'b')), 28)
        self.assertEqual(d.rejoined, d.branched)
        self.assertEqual(d.rejoined, eager.rejoined)
        self.assertEqual(len(self.created), 8)
        self.assertIsNone(d._prefix)
        for a,b in zip(d.shadow.tracks,eager.shadow.tracks):
            for name in ('x','v'):
                self.assertEqual(a.active[name].items,b.active[name].items)

    def test_zero_predecessors(self):
        obj=DeferredUnion(Tape,prefix_limit=0)
        self.gap(obj)
        self.assertEqual(obj.issue(call(14,'q'),replies=(self.no,)),28)
        self.assertFalse(obj.overflow)

    def test_overflow_never_restarts_from_shortened_history(self):
        obj=DeferredUnion(Tape,prefix_limit=3)
        self.prefix(obj)
        self.assertTrue(obj.overflow)
        self.assertIsNone(obj._prefix)
        self.gap(obj)
        self.assertEqual(obj.issue(call(14,'q'),replies=(self.no,)),63)
        self.assertTrue(obj.replay_failed)
        self.assertEqual(obj.branched,-1)
        obj.finish('q',ordinary=ordinary('q'))
        self.assertEqual(obj.issue(call(15,'n','v')),1)

    def test_known_answers_avoid_replay_even_after_overflow(self):
        for kind,reply,ledger,alias in ((3,self.no,(),'x'),(0,self.yes,(self.rotation,),'z')):
            self.created.clear()
            obj=DeferredUnion(self.factory,prefix_limit=2)
            self.prefix(obj)
            self.gap(obj,kind)
            self.assertEqual(obj.issue(call(14,'q',alias),replies=(reply,),rotations=ledger),4)
            self.assertTrue(obj.overflow)
            self.assertEqual(obj.branched,-1)
            self.assertEqual(len(self.created),4)
            self.assertFalse(obj.replay_failed)

    def test_expiry_duplicate_conflict_and_repeated_gap(self):
        for wait,replies,rotations in ((4,(),()),(0,(self.no,self.no),()),(0,(self.no,),(self.rotation,))):
            obj=DeferredUnion(Tape)
            self.gap(obj)
            for i in range(wait):
                token='w'+str(i)
                self.assertEqual(obj.issue(call(13+i,token)),63)
                obj.finish(token,ordinary=ordinary(token))
            self.assertEqual(obj.issue(call(20,'q'),replies=replies,rotations=rotations),63)
            self.assertIsNone(obj.shadow)
            self.assertIsNone(obj._prefix)
        obj=DeferredUnion(Tape)
        self.gap(obj)
        obj.issue(call(14,'q',kind=0),replies=(self.no,))
        obj.finish('q',authorizations=())
        self.assertEqual(obj.issue(call(15,'n')),63)
        self.assertIsNone(obj.shadow)

    def test_three_intervening_closes_still_allowed(self):
        obj=DeferredUnion(Tape)
        self.gap(obj)
        for i in range(3):
            token='w'+str(i)
            self.assertEqual(obj.issue(call(13+i,token)),63)
            obj.finish(token,ordinary=ordinary(token))
        self.assertEqual(obj.issue(call(16,'q'),replies=(self.no,)),28)
        self.assertEqual(obj.branched,4)

    def test_nondeterministic_replay_discards_both_extra_histories(self):
        def bad():
            lane=self.factory()
            if len(self.created)>2:
                lane.mask=2
            return lane
        obj=DeferredUnion(bad)
        self.gap(obj)
        self.assertEqual(obj.issue(call(14,'q'),replies=(self.no,)),63)
        self.assertTrue(obj.replay_failed)
        self.assertIsNone(obj.shadow)

    def test_never_exceeds_prefix_and_never_forks_without_loss(self):
        obj=DeferredUnion(self.factory)
        for i in range(MAX_PREFIX+7):
            token=str(i)
            self.assertEqual(obj.issue(call(i,token)),1)
            obj.finish(token,ordinary=ordinary(token))
            if obj._prefix is not None:
                self.assertLessEqual(len(obj._prefix),MAX_PREFIX)
        self.assertEqual(len(self.created),2)
        self.assertTrue(obj.overflow)
        self.assertIsNone(obj._prefix)

    def test_bad_limit(self):
        for limit in (-1,True,MAX_PREFIX+1,1.0,None):
            with self.assertRaises(ValueError):
                DeferredUnion(Tape,prefix_limit=limit)


if __name__=='__main__':
    unittest.main()
