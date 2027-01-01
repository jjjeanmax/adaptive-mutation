import unittest

from phase_pending467b import build, Pending
from phase_handoff469 import Machine, catalogue, partition


class Transfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root, _ = build([[('G',200,0),('R',200,0)],
                             [('H',200,4),('J',200,4),('R',200,5),('R',200,5)]])
        cls.m = Machine(cls.root)

    def test_refine_to_fixed_point(self):
        rows = catalogue(self.root)
        labels, sizes = partition(rows)
        self.assertEqual(len(self.m.all), sizes[-1])
        self.assertEqual(len(rows), len(labels))
        self.assertTrue(all(b>a for a,b in zip(sizes,sizes[1:])))
        for j,row in enumerate(rows):
            for op,(mask,dests) in row.items():
                target = self.m.rows[labels[j]][op]
                self.assertEqual(target[0], mask)
                self.assertEqual(target[1], {k:labels[v] for k,v in dests.items()})

    def test_missing_is_not_new(self):
        a,b = self.m.start(), self.m.start(None)
        self.assertTrue(b.states>a.states)
        self.assertEqual(b.begin('R'),33)
        b.finish(None)
        b.begin('R')
        b.finish(598)
        self.assertEqual(b.export(), (0,))

    def test_two_histories_survive(self):
        x,y = self.m.start(),self.m.start()
        for lane,ops in [(x,'HJ'),(y,'G')]:
            for op in ops:
                lane.begin(op)
                lane.finish(200)
        a = self.m.start(x.export()+y.export())
        for op,code in [('R',None),('R',200),('G',200),('H',200)]:
            self.assertEqual(a.begin(op),x.begin(op)|y.begin(op))
            for lane in (x,y,a):
                lane.finish(code)
            self.assertEqual(a.states,x.states|y.states)

    def test_live_handoff(self):
        a, b = self.m.start(), Pending(self.root)
        for op,k in [('H',None),('J',200),('R',200),('R',502),('G',None)]:
            token,m = b.begin(op)
            self.assertEqual(m,a.begin(op))
            a.finish(k)
            b.finish(token,k)
            a = self.m.start(a.export())

    def test_invalid_and_overlapping(self):
        for s in ((),(-1,),(True,),(len(self.m.rows),)):
            with self.assertRaises(ValueError):
                self.m.start(s)
        a = self.m.start()
        with self.assertRaises(ValueError):
            a.begin('F')
        a.begin('G')
        for action in (a.withdraw,a.export,lambda:a.begin('C'),lambda:a.finish(True)):
            with self.assertRaises(ValueError):
                action()
        a.finish(200)
        self.assertIsNone(a.withdraw())
        for action in (a.withdraw,a.export,lambda:a.begin('C'),lambda:a.finish(200)):
            with self.assertRaises(ValueError):
                action()


if __name__ == '__main__':
    unittest.main()
