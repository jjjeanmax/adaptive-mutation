"""Passive measurements, scope separation and invariance to changes in units."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from phase_replay.volume_fit import BASE, original, SOURCES
from phase_volume import VolumeStream, classify, features, relative, summary, WIDTH
from phase_gaps import ALL


def event(t, size):
    return dict(source='http',method='GET',status=200,bytes=size,occurred_s=t,
                received_s=t+.001,local_ref=(1,2))


class Volume(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.params = original(BASE)

    def setUp(self):
        self.state = VolumeStream(*self.params[:3])
        self.a, self.b = ('s','a'), ('s','b')

    def test_octaves(self):
        for x,y,z in [(0,0,0),(0,1,-17),(6,3,1),(3,7,-1),(7,6,0),(2**25,1,16)]:
            self.assertEqual(relative(x,y),z)
            self.assertEqual(relative(21*x,21*y),z)
            self.assertEqual(relative(y,x),-z)

    def test_units(self):
        h = [(.03,'http',5),(.04,'flow',0),(.12,'http',10),
             (.13,'flow',8),(.18,'flow',66),(.19,'http',41)]
        scaled = [(a,s,d*(17 if s=='http' else 41)) for a,s,d in h]
        self.assertEqual(len(features(h,.2))+747, WIDTH)
        self.assertEqual(features(h,.2),features(scaled,.2))
        self.assertNotEqual(features(h,.2),features(h,.2,constant=True))
        self.assertEqual(features(h,.2,constant=True),features([(a,s,1) for a,s,_ in h],.2))

    def test_current_is_not_its_own_reference(self):
        v = summary([(.01,2),(.18,4)],.2,.05)
        self.assertEqual((v[0],v[6],v[7],v[8]),(1,1.,0.,1))
        self.assertEqual(summary([(.05,3)],.2,.05)[0],0)

    def test_exact_cut_excluded(self):
        with self.assertRaises(ValueError):
            self.state.cut(self.a,.2,[dict(event(.1,50),received_s=.2)],SOURCES)

    def test_late_events_and_close(self):
        self.state.cut(self.a,.2,[event(.18,31)],SOURCES)
        late = dict(event(.14,1),received_s=.22)
        other = event(.23,0)
        rows = self.state.cut(self.a,.25,[late,other],SOURCES)[-1]
        self.assertEqual([x[-1] for x in rows],[1,31,0])
        self.state.close(self.a)
        self.assertNotIn(self.a,self.state.rows)

    def test_outage_and_scope(self):
        for k in (self.a,self.b):
            self.state.cut(k,.2,[event(.12,12)],SOURCES)
        s,y,z,_,h = self.state.cut(self.a,.25,[],dict(SOURCES,flow=False))
        self.assertEqual(ALL,classify(self.params[-1],s,y,z,h,.25).possible)
        self.assertNotIn(self.a,self.state.rows)
        self.assertEqual(self.state.rows[self.b],[(.12,'http',12)])
        late = dict(event(.18,5),received_s=.28)
        self.assertEqual('recovering',self.state.cut(self.a,.3,[late],SOURCES)[0])
        self.assertFalse(self.state.rows[self.a])

    def test_fallback_without_local_reference(self):
        e = event(.11,5)
        del e['local_ref']
        s,y,z,_,h = self.state.cut(self.a,.2,[e],SOURCES)
        self.assertIsNone(z)
        self.assertEqual(self.params[-1]['density'].score(y,s),classify(self.params[-1],s,y,z,h,.2))

    def test_size_not_in_control(self):
        a,b = [self.state.cut(k,.2,[event(.1,5),event(.16,n)],SOURCES)
               for k,n in [(self.a,1000),(self.b,5)]]
        self.assertEqual(a[:4],b[:4])
        self.assertNotEqual(features(a[-1],.2),features(b[-1],.2))
