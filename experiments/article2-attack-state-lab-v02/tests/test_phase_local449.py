import unittest

from phase_local449 import Client, combine, feature


class LocalHistory(unittest.TestCase):
    def test_isolation(self):
        a,b = Client(),Client()
        self.assertEqual(a.begin("O"),b.begin("O"))
        a.complete(401, False)
        b.complete(200, True)
        self.assertNotEqual(a.begin("G"),b.begin("G"))
        self.assertEqual(a.history,(("O",401,False),))

    def test_serial(self):
        a = Client()
        with self.assertRaises(ValueError):
            a.complete(200,False)
        a.begin("D")
        with self.assertRaises(ValueError):
            a.begin("G")
        for code,flag in ((True,False),(200,1),(600,True)):
            with self.assertRaises(ValueError):
                a.complete(code,flag)
        a.complete(None,False)
        self.assertNotEqual(a.begin("C"),feature((),"C"))

    def test_bounds(self):
        a = Client()
        for bad in ("?", "GC", ""):
            with self.assertRaises(ValueError):
                a.begin(bad)
        for i in range(10):
            a.begin("G")
            a.complete(200+i,False)
        self.assertEqual(len(a.history),7)
        self.assertEqual(a.history[0][1],203)

    def test_sets(self):
        self.assertEqual(combine(63,4,4),4)
        self.assertEqual(combine(1,4,4),5)
        self.assertEqual(combine(3,3,3),3)
        self.assertEqual(combine(3,1,4),7)
        for bad in (0,-1,64,True):
            with self.assertRaises(ValueError):
                combine(bad,2,2)
