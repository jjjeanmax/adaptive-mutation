import unittest

from phase_task_tree import Task, Census, Tree, End, Receiver, ALL

A = Task('numeric', 'session', 'one', 'local', 'mono', 'operation')
ROOT = Census(A, 'key', 1, 1, 1)
EMPTY = ROOT._replace(observed=10, total=3, active=0)
MSG = End(A, 'key', 10, 11)


class TreeTests(unittest.TestCase):
    def test_initial(self):
        for r in (EMPTY, ROOT._replace(active=0), ROOT._replace(total=2),
                  ROOT._replace(observed=False), ROOT._replace(token='')):
            with self.assertRaises(ValueError):
                Tree(r,confined=True)
        for flag in (1,False,None):
            with self.assertRaises(ValueError):
                Tree(ROOT,confined=flag)

    def test_late_child(self):
        t = Tree(ROOT,confined=True)
        for stamp,total,active in [(2,2,2),(4,2,1),(6,3,2),(8,3,1)]:
            self.assertFalse(t.observe(Census(A,'key',stamp,total,active)))
            self.assertIsNone(t.emit(stamp))
        self.assertTrue(t.observe(EMPTY))
        self.assertIsNone(t.emit(9))
        self.assertEqual(t.emit(11),MSG)
        self.assertIsNone(t.emit(12))

    def test_loss(self):
        t = Tree(ROOT,confined=True)
        for _ in range(10):
            self.assertFalse(t.observe(None))
        self.assertIsNone(t.emit(1000))
        self.assertTrue(t.observe(EMPTY._replace(observed=1100)))
        self.assertTrue(t.emit(1200))

    def test_inconsistent(self):
        for bad in (ROOT, Census(A,'key',4,1,1), Census(A,'key',3,2,2),
                    Census(A,'key',4,2,3), EMPTY._replace(token='bad'),
                    EMPTY._replace(task=A._replace(version='two')),
                    EMPTY._replace(active=False), EMPTY._replace(observed=-1)):
            t = Tree(ROOT,confined=True)
            t.observe(Census(A,'key',2,2,1))
            self.assertFalse(t.observe(bad))
            self.assertTrue(t.invalid)
            self.assertFalse(t.observe(EMPTY))
            self.assertIsNone(t.emit(20))

    def test_reopened(self):
        t = Tree(ROOT,confined=True)
        self.assertTrue(t.observe(EMPTY))
        self.assertFalse(t.observe(Census(A,'key',12,4,0)))
        self.assertTrue(t.invalid)
        self.assertIsNone(t.emit(13))

    def test_silence_never_means_quiet_or_completed(self):
        for mask in range(1,64):
            r = Receiver(ROOT,mask,16)
            self.assertEqual(r.status(10),(mask,'unverified'))
            self.assertEqual(r.status(16),(ALL,'expired'))
            self.assertIsNone(r.accepted)

    def test_immutable_prior(self):
        r = Receiver(ROOT,8,50)
        self.assertTrue(r.receive(MSG,12))
        self.assertEqual(r.status(12),(ALL,'coincident'))
        self.assertEqual(r.status(13),(ALL,'retired'))
        self.assertFalse(r.receive(MSG,14))
        self.assertEqual((r.mask,r.accepted),(8,12))

    def test_neighbor_generation_and_clock(self):
        r = Receiver(ROOT,8,15)
        for k in A._fields:
            foreign = A._replace(**{k:'unrelated'})
            self.assertFalse(r.receive(MSG._replace(task=foreign),12))
        for bad in (MSG._replace(token='bad'),MSG._replace(source=0),
                    MSG._replace(source=12),MSG._replace(issued=13),
                    MSG._replace(source=True)):
            self.assertFalse(r.receive(bad,12))
        self.assertEqual(r.status(14),(8,'unverified'))
        self.assertTrue(r.receive(MSG,17))
        self.assertEqual(r.status(18),(ALL,'retired'))

    def test_poisoned_times(self):
        r = Receiver(ROOT,8,50)
        r.status(14)
        with self.assertRaises(ValueError):
            r.receive(MSG,12)
        self.assertIsNone(r.accepted)
        for mask in (False,0,64):
            with self.assertRaises(ValueError):
                Receiver(ROOT,mask,50)
