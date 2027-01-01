import unittest

from phase_ordinary448 import Panel, added, simulated
from phase_lane_target448 import Trace


class HistoryTests(unittest.TestCase):
    def test_orders(self):
        for parallel in (True, False):
            events = list(simulated("G!!!GO", "GOD", parallel))
            self.assertEqual(len(events), 18)
            self.assertEqual(sum(op=="O" and code==401 for op,code,_ in events), 3)
            t = Trace()
            for op,code,flag in events:
                if op is not None:
                    t.issue(op)
                    t.registered(code,flag)
                else:
                    t.returned(flag,code)
            t.check_end()

    def test_extra_labels(self):
        def read(events):
            for op, code, _ in events:
                if op is not None:
                    yield (((op,0),(op,1)),)
        keys = list(added(read))
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(set(keys), {(op,j) for op in "GODC" for j in (0,1)})

    def test_set_inclusion_and_expiry(self):
        panel = Panel.__new__(Panel)
        panel.table = {1:(1,1,1),2:(4,8,24),3:(2,4,6)}
        feeds = [((1,2),), ((1,3),), ((1,3),)]
        a,b,c = list(panel.issue(feeds, (True,False,True)))
        for result in (a,b,c):
            for x,y in zip(result[0],result[4],strict=True):
                self.assertEqual(x&y,x)
        self.assertEqual(b[5][1],14)
        self.assertEqual(c[5][1],6)
        self.assertEqual(b[6][1],30)
