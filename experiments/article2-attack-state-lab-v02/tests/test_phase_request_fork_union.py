"""Only deterministic local observation sequences. No connections or control actions."""
import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_fork_union import ForkUnion, fork_open
from phase_request_ingress import Grant
from phase_request_open_rejoin import Receipt, Rotation
from phase_request_outcome_history import Note


class Lane:
    disabled = False

    def __init__(self):
        self.rows = []
        self.bits = 1

    def issue(self, event, *, subtype=None):
        self.rows.append((event, subtype))
        return self.bits

    def fork(self):
        other = type(self)()
        other.rows = self.rows.copy()
        other.bits = self.bits
        return other

    def finish(self, token, *, authorizations=None, ordinary=None):
        self.rows.append((token, authorizations, ordinary))
        if token == "gap":
            self.bits = 4 if authorizations else 8 if ordinary[0].status is None else 16
        return True


def event(t, token, key="x", kind=2, notes=()):
    call = Call(token, key, "POST" if kind in (0,3) else "GET", 0, kind)
    ack = tuple(Seen(n.token, n.after, n.received) for n in notes)
    return t, call, ack, None, None, notes


def ordinary(token, key="x"):
    return Result(token, key, 200, False), None, 45


class Tests(unittest.TestCase):
    def setUp(self):
        self.model = ForkUnion(Lane)
        self.no = Receipt("gap", "x", "x", 401, 3)

    def start(self, obj=None):
        obj = self.model if obj is None else obj
        obj.issue(event(0, "a", "y"))
        obj.finish("a", ordinary=ordinary("a", "y"))
        note = Note("a", "y", "y", 0, 1, True)
        obj.issue(event(2, "gap", kind=0, notes=(note,)))
        obj.finish("gap", authorizations=())

    def test_denial_applies_each_alternative(self):
        self.start()
        self.assertEqual(self.model.issue(event(4, "b"), replies=(self.no,)), 28)
        self.assertEqual(self.model.shadow.answers, (4, 8, 16))
        self.model.finish("b", ordinary=ordinary("b"))
        self.assertEqual(self.model.issue(event(5, "c", "y")), 1)
        self.assertEqual(self.model.shadow.answers, (1, 1, 1))
        self.assertEqual(self.model.rejoined, 2)

    def test_no_current_status_at_issue(self):
        self.start()
        self.assertEqual(self.model.issue(event(3, "b"), replies=(self.no,)), 63)
        self.model.finish("b", ordinary=ordinary("b"))
        self.assertEqual(self.model.issue(event(4, "c"), replies=(self.no,)), 28)
        self.assertEqual(self.model.branched, 3)

    def test_positive_rotation(self):
        self.start()
        reply = Receipt("gap", "x", "z", 200, 3)
        change = Rotation("gap", "x", "z", 0, 2)
        self.assertEqual(self.model.issue(event(4, "b", "z"), replies=(reply,),
                                          rotations=(change,)), 4)
        self.assertEqual(self.model.branched, -1)

    def test_conflict_after_recovery_invalidates(self):
        self.start()
        self.model.issue(event(4, "b"), replies=(self.no,))
        self.model.finish("wrong", ordinary=ordinary("wrong"))
        self.assertTrue(self.model.invalid)
        self.assertEqual(self.model.issue(event(5, "c", "y")), 63)

    def test_two_losses_are_outside_model(self):
        self.start()
        self.model.issue(event(4, "b", kind=3), replies=(self.no,))
        self.model.finish("b", authorizations=())
        self.assertTrue(self.model.invalid)
        self.assertEqual(self.model.issue(event(5, "c", "y")), 63)

    def test_rotation_cannot_revive_foreign_receipt(self):
        self.start()
        reply = Receipt("gap", "y", "z", 200, 3)
        change = Rotation("gap", "y", "z", 0, 2)
        self.assertEqual(self.model.issue(event(4, "b", "z"), replies=(reply,),
                                          rotations=(change,)), 63)
        self.assertIsNone(self.model.shadow)

    def test_unavailable_copy_keeps_isolation(self):
        class Alias(Lane):
            def fork(self):
                return self
        obj = ForkUnion(Alias)
        self.start(obj)
        self.assertEqual(obj.rejected, 1)
        self.assertEqual(obj.issue(event(4, "b"), replies=(self.no,)), 63)
        obj.finish("b", ordinary=ordinary("b"))
        self.assertEqual(obj.issue(event(5, "c", "y")), 1)

    def test_snapshot_is_independent_and_preserves_delivery(self):
        self.start()
        orig = self.model.shadow
        other = fork_open(orig)
        self.assertIsNot(orig.owner["a"], other.owner["a"])
        self.assertIs(other.owner["a"], other.active["y"])
        self.assertEqual(other.mail[other.active["y"]], orig.mail[orig.active["y"]])
        self.assertEqual(len(orig.mail[orig.active["y"]]), 1)
        other.mail[other.active["y"]].clear()
        self.assertTrue(other.finish("gap", authorizations=(Grant("gap", "x", 0, "z", True),)))
        self.assertIn("x", orig.active)
        self.assertEqual(len(orig.mail[orig.active["y"]]), 1)
        self.assertNotIn("z", orig.used)
        self.assertIsNotNone(orig.pending)
        with self.assertRaises(ValueError):
            fork_open(other)

    def test_no_replay_after_long_history(self):
        obs = self.model
        for i in range(1100):
            obs.issue(event(i, str(i)))
            obs.finish(str(i), ordinary=ordinary(str(i)))
        obs.issue(event(1100, "gap", kind=0))
        obs.finish("gap", authorizations=())
        no = self.no._replace(received=1100)
        self.assertEqual(obs.issue(event(1101, "b"), replies=(no,)), 28)

    def test_abandon_after_three_entries(self):
        self.start()
        for i, t in enumerate("bcde"):
            self.assertEqual(self.model.issue(event(i+3,t)), 63)
            self.model.finish(t, ordinary=ordinary(t))
        self.assertIsNone(self.model.shadow)
        self.assertEqual(self.model.issue(event(8, "f"), replies=(self.no,)), 63)

    def test_order_and_duplicate(self):
        with self.assertRaises(ValueError):
            self.model.finish("missing")
        obj = ForkUnion(Lane)
        obj.issue(event(0,"a"))
        with self.assertRaises(ValueError):
            obj.issue(event(1,"b"))
        obj = ForkUnion(Lane)
        obj.issue(event(0,"a"))
        obj.finish("a",ordinary=ordinary("a"))
        self.assertEqual(obj.issue(event(1,"a")),63)
        self.assertTrue(obj.invalid)
