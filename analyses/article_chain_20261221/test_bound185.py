"""The pairwise optimum may be below the number of different input pairs."""
import unittest
from bound185 import exact


class Limit(unittest.TestCase):
    def test_loops(self):
        self.assertEqual(exact([(1,1)]*4)['oracle_both'],0)

    def test_label_conflicts(self):
        v=exact([(1,2)]*2+[(2,1)]+[(3,4),(1,1)])
        self.assertEqual((v['same'],v['distinct'],v['oracle_both']),(1,4,3))

    def test_chain(self):
        self.assertEqual(exact([(0,1),(1,2),(2,0)])['oracle_both'],1)

    def test_empty(self):
        self.assertEqual(exact([])['oracle_both'],0)
