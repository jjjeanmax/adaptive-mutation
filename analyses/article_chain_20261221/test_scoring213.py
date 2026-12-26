import unittest

import bounds213 as b
from bounds213 import s
from score213 import x, p, t


class TimingTests(unittest.TestCase):
    def setUp(self):
        self.row = [1,1,1,1,2,3,4,5,6,7,8,9,0,0,-1]
        self.pipe = [1,2,3,4,2,4,6,8,9,10,11,12,1,1,9]
        self.early = [1,2,3,4,2,4,6,8,9,10,11,12,1,1,5]

    def test_deadlines_never_count_preparation_as_confirmation(self):
        e = self.early
        self.assertEqual(s.success(e,7,7,8,8),
                         dict(correct=True,strict=False,common=False,staged=True))
        self.assertFalse(s.success(e,10,9,8,8)['common'])
        for mask in (1,9,63):
            self.assertFalse(any(s.success(e,11,10,mask,8).values()))
        e[9] = e[8]
        self.assertFalse(any(s.success(e,10,9,8,8).values()))
        a = b.classify(e,9,True)
        self.assertEqual((a['upper_common'],a['lower_common']),(1,0))
        self.assertEqual(b.limits(a,a,'common'),[-1,1])

    def test_unavailable_never_wins(self):
        self.early[12:14] = [0,0]
        self.early[14] = 100
        s.parse(self.row+self.pipe+self.early,0,0)
        self.assertFalse(any(s.success(self.early,11,10,1,1).values()))
        self.assertFalse(any(b.classify(self.early,10,True).values()))

    def test_impossible_clocks(self):
        for i,v in [(8,4),(10,9),(12,0),(13,0),(14,9),(14,1)]:
            e = self.early.copy()
            e[i] = v
            with self.assertRaises(ValueError):
                s.parse(self.row+self.pipe+e,0,0)

    def test_queue_and_binding(self):
        slots = x.schedule(5,[3,1,2],[[] for _ in range(64)])
        self.assertEqual([z.expected.offset for z in slots],[0,3,4])
        self.assertEqual(slots[-1].expected,x.Group(5,2,4,2))
        with self.assertRaises(ValueError):
            slots[-1].publish(slots[0].expected,bytes([1,1]))

    def test_all_published_traces(self):
        rows = p.c.read('live213')
        self.assertEqual(rows['pins'],x.pins())
        sizes = []
        for j in range(24):
            key = f'r08b/{s.v.MODES[j%2]}/{j//2}/pair'
            sample = rows['records'].pop(key)
            self.assertEqual(sample['emitted']['pipe'],sample['emitted']['parallel'])
            trace = t.unpack(sample['trace'])
            for g,row in enumerate(trace):
                s.parse(row,j,g)
            sizes.append(len(trace))
        self.assertEqual(sum(sizes),10240)
        self.assertFalse(rows['records'])
