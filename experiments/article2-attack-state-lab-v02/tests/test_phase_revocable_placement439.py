import unittest

from phase_session_placement439 import choose
from phase_revocable_placement439 import Lifetime, preserve


class TestLifetime(unittest.TestCase):
    def test_two_channels(self):
        state = Lifetime()
        x,y = object(),object()
        state.finish(0,'O',200,x,True)
        state.finish(1,'O',200,y,True)
        for code in (401,409,None):
            state.finish(0,'O',200,x,True)
            state.finish(0,'C',code,None,True)
            self.assertFalse(state.applies(x))
            self.assertTrue(state.applies(y))

    def test_gap(self):
        x = object()
        state = Lifetime()
        for strict in (True,False):
            state.finish(0,'O',None,x,strict)
            self.assertEqual(state.applies(x),not strict)
            state.finish(0,'O',200,x,strict)
            state.finish(0,'C',None,None,strict)
            self.assertEqual(state.applies(x),not strict)
            state.finish(0,'G',200,None,strict)
            self.assertFalse(state.applies(x))

    def test_collision(self):
        state = Lifetime()
        x = object()
        for lane in (0,1):
            state.finish(lane,'O',200,x,True)
        self.assertFalse(state.applies(x))
        self.assertFalse(state.applies(None))

    def test_projection(self):
        for a in range(64):
            for b in range(64):
                for lane in (0,1):
                    selected = choose((a,b),lane)
                    u,v = preserve((a,b),selected)
                    self.assertEqual(u|v,a|b)
                    self.assertIn((u,v),((a,b),selected))
                    if a and b and (a,b)[lane]==(a|b):
                        self.assertEqual((u,v),selected)
