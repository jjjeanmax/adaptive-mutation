import unittest

from phase_dispatch_language import ALL, Learner, Prepared, extend


class LanguageTests(unittest.TestCase):
    def test_support_measured_in_recordings(self):
        learn = Learner(collapse=True)
        for _ in range(10):
            learn.add(0, (), 0, 3)
        table = learn.freeze()
        learn.add(1, (), 0, 1)
        self.assertEqual(table.answers(()), (ALL, ALL))
        self.assertEqual(learn.freeze().answers(()), (10, ALL))
        with self.assertRaises(TypeError):
            table.rows[((), 0)] = 1

    def test_collapse_is_local(self):
        a,b = (),()
        for value in (200, 200, 401, 200):
            a = extend(a, 0, value, True)
            b = extend(b, 0, value, False)
        self.assertEqual(a, ((0,200), (0,401), (0,200)))
        self.assertEqual(len(b),4)
        self.assertEqual(len(extend(a,1,200,True)),4)

    def test_outstanding_and_late_call(self):
        x = Prepared(Learner(collapse=True).freeze())
        x.take(0,1)
        with self.assertRaises(ValueError):
            x.alternatives()
        with self.assertRaises(ValueError):
            x.take(0,1)
        with self.assertRaises(ValueError):
            x.returned(0,200)

    def test_lost_status_cannot_match(self):
        for collapse in (True,False):
            learn = Learner(collapse=collapse)
            for i in range(2):
                learn.add(i, ((0,200),), 0, 1)
            x = Prepared(learn.freeze())
            x.take(0,0)
            x.returned(0,None)
            self.assertEqual(x.take(1,0), ALL)
            x.returned(1,200)
            self.assertEqual(x.take(2,0), ALL)

    def test_recover_after_truncation(self):
        for collapse in (True,False):
            seq = tuple((i%2,200) for i in range(32))
            learn = Learner(collapse=collapse)
            for i in range(2):
                learn.add(i, seq, 1, 4)
            x = Prepared(learn.freeze())
            for j,(m,k) in enumerate(((1,None),)+seq):
                self.assertEqual(x.take(j,m), ALL)
                x.returned(j,k)
            self.assertEqual(x.alternatives(), (ALL,16))
            self.assertEqual(x.take(33,1),16)
            x.retire()
            with self.assertRaises(ValueError):
                x.returned(33,200)

    def test_no_later_observation_in_current_answer(self):
        learn = Learner(collapse=True)
        for i in range(2):
            learn.add(i, (), 0, 1)
            learn.add(i, ((0,200),), 1, 2)
            learn.add(i, ((0,401),), 1, 4)
        table = learn.freeze()
        for status, after in ((200,4),(401,16)):
            x = Prepared(table)
            self.assertEqual(x.alternatives(), (2,ALL))
            self.assertEqual(x.take(0,0), 2)
            x.returned(0,status)
            self.assertEqual(x.alternatives(), (ALL,after))
            self.assertEqual(x.take(1,1),after)
