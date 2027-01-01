import unittest

from phase_claim460d import Dispatch, Registry
from phase_active_context460c import Contexts


class ClaimTest(unittest.TestCase):
    def setUp(self):
        src = Contexts()
        for ref,wide in ((11,False),(12,True)):
            src.open(ref,2,5)
            src.visit(ref,wide)
        self.store = Registry(src)
        self.table = self.store.prepare(3,(11,12))
        self.q = Dispatch(3,(11,12))

    def test_change_only_until_taken(self):
        self.assertTrue(self.q.offer(11))
        self.assertTrue(self.q.offer(12))
        work = self.q.take()
        self.assertFalse(self.q.offer(11))
        self.assertEqual(self.store.choose(work,self.table),8)
        with self.assertRaises(ValueError):
            self.q.take()

    def test_revision_and_foreign_table(self):
        self.q.offer(11)
        work = self.q.take()
        self.assertEqual(self.store.choose(work,self.store.prepare(5,(11,))),63)
        self.store.visit(12,False)
        self.assertEqual(self.store.choose(work,self.table),2)
        self.store.visit(11,True)
        self.assertEqual(self.store.choose(work,self.table),63)
        self.assertEqual(self.store.lookup(11,3),8)

    def test_without_offer(self):
        with self.assertRaises(ValueError):
            self.q.take()
        for ref in (0,11.0,12.0,True):
            with self.assertRaises(ValueError):
                self.q.offer(ref)
