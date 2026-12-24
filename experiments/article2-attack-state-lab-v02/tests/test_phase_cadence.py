import unittest

from phase_cadence import RollingStream
from phase_replay.blind_windows import predictors
from phase_replay.cadence import DENSE, GRID

OK = dict(auth=True,http=True,flow=True)
KEY = ('session','job')


class RollingTests(unittest.TestCase):
    def test_equal_anchors_and_scopes(self):
        self.assertEqual(DENSE[::4],GRID)
        for head,base in predictors().values():
            stream = RollingStream(base)
            pending = []
            for i,end in enumerate(DENSE[:37]):
                batch = [(0.,1),(.1,2)] if i==0 else [(DENSE[i-1],i%4)] if i%7<3 else []
                pending.extend(batch)
                x = stream.cut(KEY,end,batch,OK)
                other = stream.cut(('session','second'),end,[],OK)
                self.assertEqual(other[1],'empty_window')
                if i%4==0:
                    y = base.cut(KEY,end,pending,OK)
                    self.assertEqual(x,y)
                    self.assertEqual(head.score(*x),head.score(*y))
                    pending.clear()
            stream.close(KEY)
            self.assertEqual(stream.cut(KEY,.2,[],OK)[1],'empty_window')

    def test_no_future_or_old_input(self):
        for _,base in predictors().values():
            stream = RollingStream(base)
            stream.cut(KEY,.2,[],OK)
            for end,events in ((.3,[]),(.25,[(.25,1)]),(.25,[(.199,2)]),
                               (.25,[(.21,2),(.2,0)])):
                with self.assertRaises(ValueError):
                    stream.cut(KEY,end,events,OK)
            self.assertEqual(stream.cut(KEY,.25,[(.2,1)],OK)[1],'observed')

    def test_missing_source_and_recovery(self):
        for head,base in predictors().values():
            stream = RollingStream(base)
            stream.cut(KEY,.2,[(0.,1)],OK)
            x = stream.cut(KEY,.25,[],dict(OK,http=False))
            self.assertEqual(x,({},'missing_source'))
            for i in range(6,22):
                x = stream.cut(KEY,i*.05,[],OK)
                self.assertEqual(x[1],'recovering' if i<21 else 'empty_window')
                self.assertEqual(head.score(*x).possible,tuple(range(6)))

    def test_current_window_is_not_last_increment(self):
        for _,base in predictors().values():
            stream = RollingStream(base)
            stream.cut(KEY,.2,[(.1,1)],OK)
            for i in (5,6,7):
                self.assertEqual(stream.cut(KEY,i*.05,[],OK)[1],
                                 'observed' if i<=6 else 'empty_window')
