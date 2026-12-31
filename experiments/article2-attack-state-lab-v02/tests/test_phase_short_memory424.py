import unittest

from phase_short_memory424 import ShortMemory


class Cases(unittest.TestCase):
    def test_only_completed_calls(self):
        c = ShortMemory(2,{((),'C'):1, ((('C',None),),'D'):12,
                           ((('C',200),),'D'):4}).cursor()
        self.assertEqual(c.issue(0,'C'),1)
        with self.assertRaises(ValueError):
            c.issue(1,'D')
        c.finish(None)
        self.assertEqual(c.issue(1,'D'),12)

    def test_no_cross_task_use(self):
        m = ShortMemory(2,{((('C',200),),'D'):4})
        c = m.cursor()
        c.issue(0,'C')
        c.finish(200)
        self.assertEqual(c.issue(1,'D'),4)
        self.assertEqual(m.cursor().issue(0,'D'),63)

    def test_gap_and_repetition(self):
        c = ShortMemory(0,{((),'D'):1}).cursor()
        for n in (False,-1,1):
            with self.assertRaises(ValueError):
                c.issue(n,'D')
        self.assertEqual(c.issue(0,'D'),1)
        c.finish(200)
        with self.assertRaises(ValueError):
            c.finish(None)
        self.assertEqual(c.issue(1,'D'),1)

    def test_truncate(self):
        for d in (1,2,3):
            key = ((('C',200),)*d,'D')
            source = {key:3}
            c = ShortMemory(d,source).cursor()
            source.clear()
            for n in range(5):
                c.issue(n,'C')
                c.finish(200)
            self.assertEqual(c.issue(5,'D'),3)

    def test_bad_table(self):
        for depth,table in ((4,{}),(True,{}),(1,{((),'C'):True}),
                            (1,{((),'C'):64}),(0,{((('G',200),),'D'):1}),
                            (1,{((),'Z'):1})):
            with self.assertRaises(ValueError):
                ShortMemory(depth,table)

    def test_bad_completion(self):
        c = ShortMemory(1,{}).cursor()
        c.issue(0,'D')
        with self.assertRaises(ValueError):
            c.finish(True)
        c.finish(404)
        self.assertEqual(c.history,(('D',404),))
