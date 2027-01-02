import unittest

from phase_restart490c import Detector, learn, probability, restart


class TestRestart(unittest.TestCase):
    def setUp(self):
        self.model = learn(['GOC'+'C'*20]*24)

    def test_start_is_not_restart(self):
        d = Detector([self.model]*2)
        self.assertEqual(list(map(d.observe,'GOCC')), [0]*4)
        self.assertEqual(d.observe('G'),1)
        self.assertEqual(d.history, ('G',))

    def test_missing_breaks_adjacency(self):
        d = Detector([self.model]*2)
        self.assertFalse(any(map(d.observe,'CCCC')))
        self.assertEqual(d.observe(None),0)
        self.assertFalse(d.observe('G'))

    def test_both_sources(self):
        d = Detector([self.model, learn(['DOCCCC']*10)])
        self.assertEqual(list(map(d.observe,'CCG')),[0,0,0])

    def test_two_symbol_prefix(self):
        d = Detector([learn(['GOC']*100)]*2)
        self.assertFalse(d.observe('R'))
        self.assertFalse(d.observe('R'))
        self.assertFalse(d.observe('G'))
        self.assertEqual(d.observe('O'),2)
        self.assertEqual(d.history,('G','O'))

    def test_laplace(self):
        first,following = self.model
        self.assertEqual(probability(following, ('J','O'), 'R'),1/8)
        self.assertEqual(probability(first, (), 'G'),49/56)
        self.assertEqual(restart(self.model, ('C','C','G')),1)

    def test_bad_data(self):
        with self.assertRaises(ValueError):
            learn(['C'])
        with self.assertRaises(ValueError):
            learn(['GGY'])
        with self.assertRaises(ValueError):
            Detector([self.model])
        with self.assertRaises(ValueError):
            Detector([self.model]*2).observe('x')
