import unittest

from phase_projection462 import Prior, action, RAW, COMPUTE, ALL, DENY


class ProjectionTest(unittest.TestCase):
    def make(self):
        def vote(h,op):
            return {'G':2,'O':4,'C':8,'H':16,'R':32}.get(op,ALL)
        return Prior(vote)

    def test_prefix(self):
        p = self.make()
        for op,code in [('G',200),('O',401),('C',200),('H',200)]:
            p.begin(op)
            with self.assertRaises(ValueError):
                p.prepare()
            p.finish(code)
        self.assertEqual(p.prepare(), (True,True,True))
        self.assertEqual(p.estimate(),32)
        p.begin('G')
        p.finish(None)
        self.assertEqual(p.prepare(),(False,)*3)

    def test_reversed_and_code_loss(self):
        p = self.make()
        for op in 'COH':
            p.begin(op)
            p.finish(None)
        self.assertEqual(p.prepare(),(False,False,True))
        p.begin('C')
        p.finish(200)
        p.begin('H')
        p.finish(200)
        self.assertEqual(p.prepare(),(True,False,True))

    def test_no_unknown_as_singleton(self):
        p = Prior(lambda h,op: ALL)
        for op,code in [('O',401),('C',200),('J',200)]:
            p.begin(op)
            p.finish(code)
        self.assertEqual(p.prepare(),(False,True,False))
        self.assertEqual(action('late',1,None,p.estimate()),RAW)

    def test_decisions(self):
        for req in range(4):
            self.assertEqual(action('open',req,None,None),RAW)
            self.assertEqual(action('deny',req,None,None),DENY)
            self.assertEqual(action('compute',req,None,None),COMPUTE)
            self.assertEqual(action('compatible',req,None,None),RAW if req else COMPUTE)
            self.assertEqual(action('chain',req,(True,False,False),None),COMPUTE)
            self.assertEqual(action('direct',req,(True,False,False),None),RAW if req else COMPUTE)
            self.assertEqual(action('late',req,None,32),COMPUTE)
        for bad in (4,-1,True,None):
            with self.assertRaises(ValueError):
                action('chain',bad,None,None)

    def test_missing_signal(self):
        for bad in ((True,), (False,0,False), None):
            with self.assertRaises(ValueError):
                action('direct',2,bad,None)
        for bad in (0,-1,None,64):
            with self.assertRaises(ValueError):
                action('late',3,None,bad)
        p = self.make()
        p.begin('G')
        with self.assertRaises(ValueError):
            p.estimate()
        p.finish(None)
        with self.assertRaises(ValueError):
            p.finish(401)
