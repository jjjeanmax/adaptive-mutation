from datetime import datetime, timedelta, timezone
import unittest

from phase_prior_takes415 import Alternatives, PriorTakes
from phase_work_item415 import Assignment


class TestPriorTakes(unittest.TestCase):
    def setUp(self):
        self.watch = PriorTakes()
        self.t = datetime(2026,1,1,tzinfo=timezone.utc)
        self.a = Assignment(0, 'mapping')
        self.b = Assignment(1, 'validation')
        self.none = Alternatives(None,None,None)

    def invoke(self, milliseconds, observed=None, key=1, role='mapping'):
        return self.watch.advance(self.t + timedelta(milliseconds=milliseconds),
                                  {key: role}, observed or {})[key]

    def test_strictly_prior(self):
        self.assertEqual(self.invoke(0,{2:self.a}), self.none)
        self.assertEqual(self.invoke(1), Alternatives(self.a,self.a,self.a))

    def test_no_self_or_reinforcement(self):
        self.invoke(0,{2:self.a})
        self.invoke(999)
        self.assertEqual(self.invoke(1000,key=2),self.none)

    def test_boundary(self):
        self.invoke(0,{2:self.a})
        self.assertEqual(self.invoke(1000).recent,self.a)
        self.assertEqual(self.invoke(1001), Alternatives(self.a,None,None))

    def test_two_users(self):
        self.invoke(0,{2:self.a,3:self.b})
        self.assertEqual(self.invoke(1), Alternatives(None,None,self.a))
        self.assertEqual(self.invoke(2,role=None),self.none)

    def test_not_a_majority_vote(self):
        self.invoke(0,{2:self.a,3:self.a,4:self.b})
        self.assertEqual(self.invoke(1).recent,None)
        self.invoke(3,{4:self.a})
        self.assertEqual(self.invoke(5), Alternatives(self.a,None,self.a))
        self.assertEqual(self.invoke(1003).recent,self.a)

    def test_separate_items_same_worker(self):
        self.invoke(0,{2:self.a,3:self.a})
        self.assertEqual(self.invoke(1,key=2), Alternatives(self.a,self.a,self.a))

    def test_missing_role_conflict(self):
        self.invoke(0,{2:self.b})
        self.assertEqual(self.invoke(1), Alternatives(self.b,self.b,None))

    def test_unordered(self):
        self.invoke(1,{2:self.a})
        with self.assertRaises(ValueError):
            self.invoke(1)
        with self.assertRaises(ValueError):
            self.invoke(0)

    def test_bad_inputs(self):
        with self.assertRaises(ValueError):
            self.invoke(0,{1:self.b})
        with self.assertRaises(ValueError):
            self.invoke(0,{2:None})
        with self.assertRaises(ValueError):
            self.invoke(0,role='wrong')
        with self.assertRaises(ValueError):
            self.watch.advance(datetime(2026,1,1),{},{})
        self.assertEqual(self.invoke(0),self.none)
