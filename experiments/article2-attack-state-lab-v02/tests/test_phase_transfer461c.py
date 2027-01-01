import unittest

from phase_transfer461c import Memory, Prefixes, ALL


class Transfer(unittest.TestCase):
    def make(self,s):
        m = Memory()
        for op in s:
            m.finish(op,200)
        return m

    def test_long_cycle(self):
        x,y = self.make('GOCCC'+'HJ'*25),self.make('GOC'+'HJ'*25)
        self.assertEqual(x.recent,y.recent)
        self.assertNotEqual(x.prep,y.prep)
        self.assertEqual(x.context('R'),self.make('CCC').recent)
        self.assertEqual(x.context('C'),x.recent)

    def test_generation(self):
        self.assertEqual(self.make('GOCCCJHG').prep,(('G',200),))
        self.assertEqual(self.make('JHRJR').prep,())
        self.assertEqual(self.make('DOCC').prep,self.make('OCC').recent)

    def test_extension(self):
        h = self.make('GOC').prep
        p = Prefixes([(h,'R',0),(h,'R',5),(h[1:],'R',5)])
        self.assertEqual(p.issue(h,'R'),(33,False))
        self.assertEqual(p.issue(self.make('DOC').prep,'R'),(32,True))
        self.assertEqual(p.issue(h[-1:],'R'),(ALL,False))

    def test_two_classes(self):
        h = self.make('CCC').prep
        for n in range(8):
            m = Prefixes([(h,'R',5)]*n+[(h,'R',0)]*(7-n))
            q,d = m.issue(h,'R')
            self.assertEqual(q==32,d)

    def test_invalid(self):
        with self.assertRaises(ValueError):
            self.make('GOZ')
        with self.assertRaises(ValueError):
            Prefixes([((),'R',True)])
        with self.assertRaises(ValueError):
            Prefixes([])
