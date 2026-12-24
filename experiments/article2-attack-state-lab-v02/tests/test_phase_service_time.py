"""Only arrived server measurements, independently scoped by the caller."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from phase_replay.service_time_fit import durations, BASE, original, SOURCES
from phase_service_time import ServiceStream, classify, partition, features, EXTRA, band
from phase_gaps import Routine, ALL


def event(t, duration=.1):
    return dict(source='http',method='GET',status=200,bytes=100,occurred_s=t,
                received_s=t+.001,local_ref=(1,2),service_ms=duration)


class TestService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.params = original(BASE)

    def setUp(self):
        self.state = ServiceStream(*self.params[:3])
        self.a = ('s','a')
        self.b = ('s','b')

    def test_receipt_not_derived_start(self):
        late = dict(event(.1,50.),received_s=.2)
        with self.assertRaises(ValueError):
            self.state.cut(self.a,.2,[late],SOURCES)

    def test_no_role_or_task_in_join(self):
        x = event(.1)
        del x['service_ms']
        record = dict(events=[dict(x,latency_ms=.1,actor='hidden')])
        self.assertEqual(durations([x],[record],1.),[event(.1)])
        with self.assertRaises(ValueError):
            durations([x],[record,record],1.)

    def test_missing_is_not_zero(self):
        a,y,z,_,parts = self.state.cut(self.a,.2,[event(.18,None)],SOURCES)
        self.assertIsNone(parts)
        self.assertEqual(classify(self.params[-1],a,y,z,parts,.2),
                         self.params[-1]['recurrence'].score(z,a))
        _,_,_,_,parts = self.state.cut(self.b,.2,[event(.18,0.)],SOURCES)
        self.assertEqual(parts[0][0],[(.18,0.)])
        self.assertEqual(features(parts,.2)[2],0)
        self.assertIsNone(self.state.cut(self.a,.25,[event(.21)],SOURCES)[-1])

    def test_outage_and_scope(self):
        self.state.cut(self.a,.2,[event(.1)],SOURCES)
        self.state.cut(self.b,.2,[event(.1)],SOURCES)
        a,y,z,_,parts = self.state.cut(self.a,.25,[],dict(SOURCES,http=False))
        self.assertEqual(classify(self.params[-1],a,y,z,parts,.25).possible,ALL)
        self.assertNotIn(self.a,self.state.times)
        self.assertIn(self.b,self.state.times)
        self.state.close(self.b)
        self.assertEqual(self.state.times,{})

    def test_reference_independent_control(self):
        left = self.state.cut(self.a,.2,[event(.15,.01)],SOURCES)
        right = self.state.cut(self.b,.2,[event(.15,.02)],SOURCES)
        self.assertEqual(left[:4],right[:4])
        self.assertNotEqual(features(left[-1],.2),features(right[-1],.2))
        self.assertEqual(features(left[-1],.2,2),features(right[-1],.2))
        self.assertEqual(len(features(left[-1],.2)),EXTRA)

    def test_residuals_at_identical_times(self):
        lex = Routine([[0,0,0,0]])
        raw,residual = partition([(.1,0,k) for k in range(5)],lex)[0]
        self.assertEqual(len(raw),5)
        self.assertEqual(residual,[(.1,4)])
        self.assertEqual(band(.015),4)

    def test_invalid_times(self):
        for v in (float('nan'),float('inf'),True,-1,'1'):
            with self.assertRaises(ValueError):
                self.state.cut(self.a,.2,[event(.19,v)],SOURCES)
        with self.assertRaises(ValueError):
            features([],.2,0)


if __name__ == '__main__':
    unittest.main()
