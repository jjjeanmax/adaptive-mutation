import unittest

from phase_request_clock_ticks import TickClock, discrete
from phase_request_renewal import Renewal
from test_phase_request_anonymous import Model
from test_phase_request_prefix_odds import source


class TestClockTicks(unittest.TestCase):
    def test_zero_is_an_ordered_observation(self):
        self.assertEqual(discrete([0]*8,0,zeros=True),(17,18))
        self.assertIsNone(discrete([0]*8,0,zeros=False))
        self.assertIsNone(discrete([1]*8,0,zeros=False))
        self.assertIsNone(discrete([0]*7,0,zeros=True))

    def test_survival(self):
        data = [0]*5 + [1]*5 + [2]*3
        self.assertEqual(discrete(data,1,zeros=True),(11,18))
        self.assertEqual(discrete(data,1,zeros=False),(11,18))
        self.assertEqual(discrete(data,3,zeros=True),(1,2))
        self.assertRaises(ValueError,discrete,[-1]*8,1,zeros=True)

    def test_translations_and_single(self):
        streams = [TickClock(Model(),[source(),source()],tick=20) for _ in range(2)]
        control = Renewal(Model(),[source(),source()])
        for i in range(48):
            t,lane = 7*i+i*i,i%2
            a = streams[0].issue_at(t,'GET','C')
            b = streams[1].issue_at(t+10,'GET','C')
            raw = control.issue_at(t,'GET','C',units=(1,20))
            self.assertEqual(a[:3],(raw[0],raw[2],raw[5]))
            self.assertEqual(a[5],b[4])
            self.assertEqual(b[5],a[4])
            for s,off in ((streams[0],0),(streams[1],10),(control,0)):
                s.observe(200)
                s.returned_at(t+off+1,lane,200)
        s = TickClock(Model(),[source(),source()],1)
        self.assertEqual(len(set(s.issue_at(0,'GET','G'))),1)

    def test_simultaneous_ticks_distinct_histories(self):
        s = TickClock(Model(),[source(),source()],tick=20)
        s.samples[0].extend([(0,3,None)]*32)
        s.samples[1].extend([(0,50,None)]*32)
        s.last[:] = [100,100]
        outputs = s.issue_at(103,'GET','G')
        self.assertIsNone(outputs[3].lane)
        self.assertEqual(outputs[4].lane,0)
        self.assertEqual(outputs[5].lane,0)
