from types import SimpleNamespace
import unittest
from phase_route473 import Route


class TestRoute(unittest.TestCase):
    def setUp(self):
        self.m = SimpleNamespace(rows=[
            {op: (mask, {None: 1, 200: 1, 409: 1}) for op in 'DCG'}
            for mask in (2,8)])

    def changed(self, mode='both', code=None):
        observer=Route(self.m,mode)
        observer.begin('D','a')
        observer.finish(code)
        observer.begin('G',None)
        observer.finish(200)
        return observer

    def test_change(self):
        s=self.changed()
        self.assertEqual(s.begin('C','b'),2)
        s.finish(None)
        self.assertEqual(s.begin('C','b'),8)

    def test_continuity(self):
        self.assertEqual(self.changed(code=200).begin('C','b'),8)
        self.assertEqual(self.changed(code=409).begin('C','b'),2)
        self.assertEqual(self.changed().begin('C',None),8)
        self.assertEqual(self.changed().begin('C','a'),8)
        self.assertEqual(self.changed('base').begin('C','b'),8)
        self.assertEqual(self.changed('uncertain').begin('C','b'),10)

    def test_boundary(self):
        for mode in Route.MODES:
            got=self.changed(mode).begin('D','a',new=True)
            self.assertEqual(got,8 if mode in ('base','instance') else 2)

    def test_no_bridge_after_missing_route(self):
        s=self.changed()
        s.begin('D',None)
        s.finish(None)
        self.assertEqual(s.begin('D','b'),8)

    def test_no_previous_phase(self):
        self.m.rows[0]['D']=(1,{None:1})
        self.assertEqual(self.changed().begin('C','b'),8)
        self.assertEqual(self.changed('direct').begin('C','b'),2)

    def test_bad_input(self):
        s=self.changed()
        for op,dest in [('G','a'),('C',False),('D',''),('Y',None)]:
            with self.assertRaises(ValueError):
                s.begin(op,dest)
        with self.assertRaises(ValueError):
            s.finish(200)
        with self.assertRaises(ValueError):
            s.begin('C','c',new=1)
        s.begin('C','a')
        with self.assertRaises(ValueError):
            s.begin('C','b',new=True)
