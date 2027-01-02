import unittest

from phase_consensus479d import Consensus
from phase_probe479c import Probe


class Base:
    def start(self, rule):
        assert rule=='defer'
        return self

    def begin(self, op):
        return 2

    def finish(self, code):
        pass


class TestConsensus(unittest.TestCase):
    def setUp(self):
        links = {200:0,401:1,None:0}
        self.probe = Probe([{'A':(1,links),'B':(x,links)} for x in (4,8)])

    def test_correct_when_unanimous(self):
        c = Consensus(Base(),self.probe)
        self.assertEqual(c.begin('A'),1)
        c.finish(None)
        self.assertEqual(c.question('B'),200)
        self.assertEqual(c.begin('B',False),8)
        c.finish(200)
        self.assertEqual(c.begin('B'),4)

    def test_uncertainty_is_visible(self):
        c = Consensus(Base(),self.probe)
        with self.assertRaises(ValueError):
            c.unresolved()
        c.begin('A')
        c.finish(None)
        self.assertEqual(c.begin('B'),2)
        self.assertTrue(c.unresolved())
        self.assertEqual(c.last,(2,12))

    def test_reject_out_of_order(self):
        c = Consensus(Base(),self.probe)
        with self.assertRaises(ValueError):
            c.finish(None)
        c.begin('B')
        with self.assertRaises(ValueError):
            c.begin('B')
        with self.assertRaises(ValueError):
            c.finish(599)
        c.finish(200)
        self.assertEqual(c.begin('A'),1)


if __name__=='__main__':
    unittest.main()
