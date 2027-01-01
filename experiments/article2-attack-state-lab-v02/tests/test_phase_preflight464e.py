import unittest

from phase_balance464d import Segment
from phase_preflight464e import Observer,Emissions


class Preflight(unittest.TestCase):
    def setUp(self):
        self.lines=[[('O',200,0),('C',200,0)],[('O',401,2),('C',200,3)]]
        self.model=Emissions(Segment(self.lines),self.lines)

    def test_no_current_status(self):
        for cached in (True,False):
            for code,expected in [(401,8),(200,1),(None,9)]:
                m=Observer(self.model,ready=cached)
                x=m.begin('O')
                self.assertEqual(x[0],5)
                m.finish(code)
                self.assertEqual(x[0],5)
                self.assertEqual(m.begin('C')[0],expected)
                m.finish(200)

    def test_bad_stream(self):
        m=Observer(self.model)
        with self.assertRaises(ValueError):
            m.finish(200)
        with self.assertRaises(ValueError):
            m.begin('ROLE')
        self.assertEqual(m.begin('X')[0],63)
        with self.assertRaises(ValueError):
            m.begin('O')
        m.finish(404)
        self.assertEqual(m.states,{None:1.0})

    def test_cache(self):
        a,b=Observer(self.model),Observer(self.model,ready=True)
        for op,code in [('O',401),('C',None),('C',500),('H',None),('O',200)]:
            self.assertEqual(a.begin(op),b.begin(op))
            a.finish(code)
            b.finish(code)
            self.assertEqual(a.states,b.states)


if __name__=='__main__':
    unittest.main()
