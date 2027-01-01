import unittest

from phase_lane_target448 import Trace
from phase_order449 import Latest, MODES, attach, ordered, project


def full(events):
    stream = Trace()
    for kind, code, flag in events:
        if kind is None:
            stream.returned(flag,code)
        else:
            yield (stream.issue(kind),)*3
            stream.registered(code,flag)
    stream.check_end()


class OrderTest(unittest.TestCase):
    def test_return_identity(self):
        for lane in (0,1):
            source = [("G",200,False),(None,200,lane),("O",401,False),(None,401,1-lane)]
            a,b = list(ordered(full,source))
            self.assertEqual(a[0][0][-4:],(0,0,0,0))
            self.assertEqual(b[0][lane][-4:],(0,0,0,1))
            self.assertEqual(b[0][1-lane][-4:],(1,0,1,-1))
            self.assertEqual(project(b[0][0],"single"),list(full(source))[1][0][0])
            self.assertEqual(b[0][0][-1],-b[0][1][-1])

    def test_unchanged_before_return(self):
        sources = [[("G",code,False),("O",200,False),(None,200,side),(None,code,1-side)]
                   for code,side in ((401,1),(200,0))]
        a,b = (list(ordered(full,s)) for s in sources)
        self.assertEqual(a,b)
        self.assertEqual(a[1][0][0][-1],0)
        with self.assertRaises(ValueError):
            attach(a[0],True)

    def test_union(self):
        model = Latest.__new__(Latest)
        model.table = {1:(1,)*8, 2:(2,)*8}
        v1,v2 = ((1,1),)*3, ((2,2),)*3
        out = list(model.issue([v1,v2,v2],[True,False,True]))
        self.assertEqual(len(out[1]),len(MODES))
        self.assertEqual(out[1][0],(2,2))
        self.assertEqual(out[1][1:],((3,3),)*(len(MODES)-1))
        self.assertEqual(out[2],((2,2),)*len(MODES))
