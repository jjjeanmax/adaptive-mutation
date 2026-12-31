import unittest

from phase_attempt_intake import Intake

A, B, C = (1, 1), (2, 1), (1, 2)


class TestAttemptIntake(unittest.TestCase):
    def trace(self):
        o=Intake()
        o.receive(1,'queued',A)
        o.receive(2,'active',A)
        o.receive(3,'queued',B)
        o.receive(4,'change',B,False)
        return o

    def test_prior_is_not_live(self):
        o=self.trace()
        o.receive(5,'closed',A)
        o.receive(6,'change',A,True)
        x=o.receive(7,'active',B)
        self.assertEqual(x.prior_overlap,(A,))
        self.assertEqual(x.active_overlap,())
        self.assertIs(x.live_change,False)
        self.assertIs(x.review,True)
        self.assertIs(x.own_change,False)
        self.assertFalse(x.automatic_defender_action_authorized)

    def test_no_retroactive_upgrade(self):
        o=self.trace()
        a=o.receive(7,'active',B)
        o.receive(9,'change',A,True)
        self.assertIsNone(a.review)
        self.assertIsNone(o.notes[B].review)

    def test_equal_time_change_not_available(self):
        o=self.trace()
        o.receive(7,'change',A,True)
        self.assertIsNone(o.receive(7,'active',B).review)

    def test_isolate_attempts(self):
        o=self.trace()
        o.receive(5,'queued',C)
        o.receive(6,'change',A,True)
        o.receive(7,'change',C,False)
        o.receive(8,'closed',A)
        self.assertFalse(o.receive(9,'active',C).review)

    def test_incomplete_or_conflicting_stream(self):
        for args in [(4,'active',A),(4,'closed',B),(5,'change',B,True),
                     (5,'change',A,1),(3,'active',B),(6,'queued',B),(5,'active',(2,0))]:
            o=self.trace()
            with self.assertRaises(ValueError):
                o.receive(*args)
            with self.assertRaises(ValueError):
                o.receive(10,'active',B)

    def test_queue_and_execution_differ(self):
        o=Intake()
        o.receive(1,'queued',A)
        o.receive(2,'queued',B)
        o.receive(3,'change',A,True)
        o.receive(4,'change',B,False)
        o.receive(5,'active',A)
        x=o.receive(6,'active',B)
        self.assertIs(x.review,False)
        self.assertIs(x.live_change,True)
