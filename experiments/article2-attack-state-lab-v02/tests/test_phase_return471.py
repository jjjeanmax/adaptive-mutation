import unittest

from phase_pending467b import build
from phase_handoff469 import Machine
from phase_return471 import Return,Support


class Restart(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def row(*specs):
            return [(o,200,int(q)) for o,q in specs]
        cls.lines = [row('G0','C1','O2','C1'),row('G0','D1','O2','D1'),
                     row('G0','X1','C3','C1'),row('G0','X1','H4','J4','R5','X1'),
                     row('G0','X1','D3','X1'),row('H4','X1')]
        cls.support = Support(cls.lines)
        cls.table = Machine(build(cls.lines)[0])

    def test_exclude_observed(self):
        self.assertEqual(self.support.restart,{'C'})
        with self.assertRaises(ValueError):
            Support([])
        with self.assertRaises(ValueError):
            Support([[('C',200,False)]])

    def test_staged(self):
        for mode in Return.MODES:
            base = Return(self.table,self.support,'base')
            x = Return(self.table,self.support,mode)
            a = x.begin('H')
            self.assertEqual(a,base.begin('H'))
            self.assertEqual(a,16)
            x.finish(None,notice=True)
            base.finish(None,notice=True)
            start = base.begin('C')
            self.assertEqual(x.begin('C'), (start if mode in ('base','code') else
                                            start|2 if mode=='union' else 2))
            x.finish(200)
            base.finish(200)
            self.assertEqual(x.lane.export(),base.lane.export())

    def test_reject(self):
        with self.assertRaises(ValueError):
            Return(self.table,self.support,'illegal')
        x = Return(self.table,self.support,'switch')
        with self.assertRaises(ValueError):
            x.finish(None)
        x.begin('H')
        with self.assertRaises(ValueError):
            x.begin('C')
        with self.assertRaises(ValueError):
            x.finish(True)
        with self.assertRaises(ValueError):
            x.finish(200,notice=1)
        x.finish(None)
        self.assertIsNone(x.open)

    def test_no_feedback(self):
        s = self.support
        for mode in ('code','switch'):
            x = Return(self.table,s,mode)
            x.begin('H')
            x.finish(409,notice=True)
            self.assertEqual(x.begin('C'),2)
            x.finish(None)
            self.assertNotEqual(x.prev[1],'H')
