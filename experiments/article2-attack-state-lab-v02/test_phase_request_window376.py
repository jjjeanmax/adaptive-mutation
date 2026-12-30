import unittest

from phase_request_window376 import Window


class WindowTests(unittest.TestCase):
    def series(self,w,t):
        out=[w.reply(t+j,a,200) for j,a in enumerate("GDGCG")]
        self.assertEqual([x is not None for x in out],[False,False,True,False,True])
        return out[2],out[4]

    def test_past_only(self):
        w=Window()
        x,y=self.series(w,0)
        self.assertFalse(x.sample or y.sample)
        w.reply(5,"O",401)
        a,b=self.series(w,6)
        self.assertTrue(a.sample and b.sample and a.prior_open)
        self.assertFalse(a.middle or a.depth or a.lower)
        self.assertTrue(b.middle and b.depth and b.upper)
        self.assertFalse(y.sample)
        with self.assertRaises(ValueError):
            w.reply(10,"O",200)

    def test_interruption(self):
        for op,status in ((None,200),("G",None),("D",409),("O",0),("J",200)):
            w=Window()
            self.series(w,0)
            w.reply(5,op,status)
            w.reply(6,"O",401)
            self.assertFalse(self.series(w,7)[1].sample)

    def test_single_and_separate(self):
        w=Window()
        w.reply(0,"G",200)
        w.reply(1,"O",200)
        a,b=self.series(w,2)
        self.assertTrue(b.prior_open and not a.sample)
        w.reply(7,"O",200)
        self.assertTrue(self.series(w,8)[1].middle)
        self.assertFalse(self.series(Window(),8)[1].middle)

    def test_clock_stress(self):
        w=Window(deform=True)
        self.series(w,0)
        w.reply(5,"O",200)
        a,b=self.series(w,6)
        self.assertTrue(a.middle and not a.depth and b.depth)
        w.reply(11,"O",200)
        self.assertFalse(self.series(w,12)[1].middle)
