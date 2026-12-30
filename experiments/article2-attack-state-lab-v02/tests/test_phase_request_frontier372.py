import unittest

from phase_request_frontier372 import Frontier, Candidate, hazard, early


class FrontierTest(unittest.TestCase):
    def make(self):
        a = Frontier()
        for op,code in [('G',200), ('D',401), ('G',200)]:
            a.reply(op,code)
        return a

    def test_opportunity(self):
        a = self.make()
        self.assertEqual(a.depth,1)
        self.assertIsNotNone(a.suspend())
        self.assertIsNone(a.suspend())
        a.reply('C',401)
        self.assertTrue(a.reply('G',200))
        self.assertEqual(a.depth,2)
        a.reply('O',200)
        self.assertFalse(a.reply('G',200))
        self.assertEqual(a.depth,0)

    def test_incomplete(self):
        for op,code in [('X',0),('D',409),('C',None),(None,200),('O',200)]:
            a = self.make()
            a.reply(op,code)
            self.assertFalse(a.reply('G',200))
            self.assertIsNone(a.suspend())

    def test_old_job(self):
        for reset in (True,False):
            a = self.make()
            c = a.suspend()
            if reset:
                a.reset()
            else:
                a.reply('C',401)
            self.assertIsNone(c.at_dispatch(c,'O'))

    def test_claim_once(self):
        a,b = self.make().suspend(),self.make().suspend()
        self.assertIsNone(a.at_dispatch(b,'O'))
        self.assertIsNone(a.at_dispatch(a,'O'))
        self.assertEqual(b.at_dispatch(b,'O'),5)
        self.assertIsNone(b.at_dispatch(b,'O'))

    def test_cancel(self):
        c = self.make().suspend()
        c.cancel()
        self.assertIsNone(c.at_dispatch(c,'D'))

    def test_scope_and_type(self):
        for op,mask in zip(('D','C','X','O','G','J','H','R',None),(2,2,2,4,None,None,None,None,None)):
            for matched in (True,False):
                c = self.make().suspend()
                answer = c.at_dispatch(c,op,matched_routine_possible=matched)
                self.assertEqual(answer, mask|int(matched) if mask else None)

    def test_invalid(self):
        for op,code in [('GG',200),('O',True),('D',600)]:
            with self.assertRaises(ValueError):
                Frontier().reply(op,code)
        c = Candidate()
        with self.assertRaises(ValueError):
            c.at_dispatch(c,'CC')

    def test_shrink_and_tail(self):
        t = [(5,5),(18,18)]+[(0,0)]*29+[(3,6)]
        self.assertEqual(hazard(t,3),(.5,0))
        self.assertIsNone(early(t,1))
        self.assertEqual(early(t,2),4)
        self.assertEqual(early(t,2,broad=True),7)
        self.assertEqual(hazard(t,400),(.5,6))
        with self.assertRaises(ValueError):
            hazard(t,0)
