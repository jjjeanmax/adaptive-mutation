import unittest

from phase_admission466 import Lane,Observer,Reduced,compile_lag
from phase_lag465c import LagModel,Reader

ROWS=[
    [('G',200,0),('D',200,0),('G',200,0),('C',200,0),('G',200,0)],
    [('G',200,1),('O',401,2),('O',200,2),('C',200,3),('H',200,4),('R',200,5)]
]


class Service(unittest.TestCase):
    def setUp(self):
        self.model=LagModel(ROWS)
        self.fast=compile_lag(ROWS,self.model)
        self.lane=Lane()
        self.s=Observer(self.lane,self.fast,'fast')

    def test_isolation(self):
        a,b=self.lane,Lane()
        t,u=a.accept('G'),b.accept('G')
        self.assertEqual(t,u)
        for obj in [None,u,(1,'G')]:
            with self.assertRaises(ValueError):
                self.s.issue(obj)
        with self.assertRaises(ValueError):
            a.accept('D')
        with self.assertRaises(ValueError):
            a.close()
        with self.assertRaises(ValueError):
            Observer(a,self.model,'phase')
        self.s.issue(t)
        with self.assertRaises(ValueError):
            self.s.finish(u,200)
        self.s.finish(t,200)
        with self.assertRaises(ValueError):
            self.s.issue(t)
        a.release(t)
        a.close()
        with self.assertRaises(ValueError):
            a.accept('D')
        with self.assertRaises(ValueError):
            self.s.issue(t)

    def test_two_full_losses(self):
        s=Observer(self.lane,self.model,'phase')
        direct=Reader(self.model)
        for j,(op,code,_) in enumerate(ROWS[1]):
            t=self.lane.accept(op)
            if j in (0,3):
                self.assertEqual(s.issue(t),direct.begin(op,missing=j and 2)[0])
                self.assertEqual(s.gap,j and 2)
                s.finish(t,code)
                direct.finish(code)
            self.lane.release(t)
        self.assertEqual(s.reader.state,direct.state)

    def test_identical_current_code_hidden(self):
        answers=[]
        for code in (200,401):
            lane=Lane()
            s=Observer(lane,self.fast,'fast')
            t=lane.accept('O')
            answers.append(s.issue(t))
            s.finish(t,code)
            lane.release(t)
        self.assertEqual(*answers)

    def test_missing_return_and_big_gap(self):
        for k in (0,5):
            lane=Lane()
            s=Observer(lane,self.fast,'fast')
            for _ in range(k):
                lane.release(lane.accept('G'))
            t=lane.accept('C')
            m=s.issue(t)
            if k:
                self.assertEqual(m,63)
            s.finish(t,None)
            lane.release(t)
            self.assertTrue(s.invalid)
            self.assertEqual(s.issue(lane.accept('O')),63)

    def test_sender_restart(self):
        s=Observer(self.lane,self.model,'sender')
        for _ in range(2):
            t=self.lane.accept('G')
            s.issue(t,1)
            s.finish(t,200)
            self.lane.release(t)
        self.assertTrue(s.invalid)
        self.assertFalse(self.s.invalid)

    def test_reduced_no_phase(self):
        model=Reduced(ROWS)
        r=Reader(model)
        for op,code in [('G',200),('O',401),('C',200)]:
            answer=r.begin(op,missing=1)
            self.assertAlmostEqual(sum(answer[2]),1.0)
            r.finish(code)
            self.assertEqual(r.state,{(op,code):1.0})
        for v in [None,('O',401)]:
            p=sum(w for op in 'GDCRXOHJ' for u,q,w in model.options(3,'phase')(v,op,None))
            self.assertAlmostEqual(p,1)

    def test_bad_values_and_unknown(self):
        with self.assertRaises(ValueError):
            compile_lag(ROWS,self.model,cap=1)
        with self.assertRaises(ValueError):
            self.lane.accept('V')
        t=self.lane.accept('X')
        self.assertEqual(self.s.issue(t),63)
        with self.assertRaises(ValueError):
            self.s.finish(t,True)
        self.s.finish(t,404)
        self.assertEqual(self.s.state,0)
