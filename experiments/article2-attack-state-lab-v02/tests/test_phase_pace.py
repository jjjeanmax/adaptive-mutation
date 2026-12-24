import random
import unittest
from phase_background import BackgroundStream
from phase_pace import PaceStream, shares
from phase_replay.pace_fit import warp, overlay
from phase_replay.order_fit import SOURCES


class PaceTests(unittest.TestCase):
    def test_normalization_and_bounded_history(self):
        a,b = [(0.,1)],[(.05,2),(.06,2)]
        values = shares([a,b])
        self.assertEqual((values['share3_u1'],values['share3_u2']),(.5,.5))
        self.assertNotIn('share3_u1',shares([a,b,b,b]))
        self.assertNotIn('share6_u1',shares([a]+[b]*6))
        self.assertEqual(shares([]),{})

    def test_monotone_control_clock(self):
        f = [1.,1.5,1.2]
        self.assertEqual([warp(t,f) for t in (0.,1.,2.,3.,4.,5.)],[0.,1.,2.,3.5,5.,6.2])

    def test_noise_is_reproducible_and_clipped(self):
        e = [(.1,2),(.11,1),(4.,1)]
        x,y = [overlay(e,60.,.75,random.Random(8624)) for i in range(2)]
        self.assertEqual(x,y)
        self.assertTrue(x and all(0<=t<60 for t,j in x))
        self.assertEqual(overlay(e,50.,0.,random.Random(2)),[])

    def test_nested_projection_with_explicit_quality(self):
        p = PaceStream(vocabulary=[],normalized=True)
        a = PaceStream(vocabulary=[],normalized=False)
        b = BackgroundStream(vocabulary=[],extra=True)
        for i in range(9):
            events = [(i*.2+.01,2)]
            flags = dict(SOURCES,auth=i!=2)
            args = (('s','t'),(i+1)*.2,events,flags)
            base = b.cut(*args)
            self.assertEqual(base,a.cut(*args))
            extra,status = p.cut(*args)
            self.assertEqual((dict((k,v) for k,v in extra.items() if not k.startswith('share')),status),base)
            if status in ('missing_source','recovering'):
                self.assertEqual(extra,{})
            else:
                self.assertTrue(any(k.startswith('share') for k in extra))
