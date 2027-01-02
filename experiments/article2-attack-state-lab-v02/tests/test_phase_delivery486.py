import unittest
from types import SimpleNamespace
from unittest.mock import patch

from phase_delivery486 import Observer


class Base:
    def __init__(self):
        self.items = []

    def issue(self, rank, verb, op):
        self.op = op
        return 2 if self.items else 3

    def finish(self, status):
        self.items.append((self.op, status))


class Product:
    def request(self, op):
        return 3, 3, 1, 1

    def completed(self, status):
        self.last = status


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        with patch("phase_delivery486.Stream", Base):
            self.line = Observer((), SimpleNamespace(start=Product),
                                 SimpleNamespace(rows=[{(3, 'C', 1, 1): 1}]))

    def test_backup_cannot_supply_a_status(self):
        a,b,c = self.line.issue(0, None, 'C')
        self.assertEqual((a,b,c), ((0,0,0),(3,1,1),(3,1,1)))
        with self.assertRaises(ValueError):
            self.line.finish(200)
        self.line.finish(None)
        self.assertEqual(self.line.merged.base.items, [('C',None)])

    def test_split_retains_primary_history(self):
        self.line.issue(0,None,'D')
        self.line.finish(None)
        a,b,c = self.line.issue(1,'C','C')
        self.assertEqual(a,c)
        self.assertEqual((a,b), ((3,1,1),(2,2,1)))

    def test_loss_resets_override(self):
        self.line.issue(0, 'O', 'O')
        self.line.finish(401)
        self.assertEqual(self.line.issue(1,None,None), ((0,0,0),)*3)
        self.line.finish(None)
        for side in self.line.original, self.line.merged:
            self.assertIsNone(side.product.last)
            self.assertEqual(side.base.items,[('O',401)])

    def test_duplicate_sources_are_one_operation(self):
        self.line.issue(0,'G','G')
        self.line.finish(200)
        self.line.issue(1,'C',None)
        self.line.finish(401)
        for side in self.line.original, self.line.merged:
            self.assertEqual(side.base.items,[('G',200),('C',401)])

    def test_order_and_type(self):
        for i,x,y in [(False,'G',None),(1,None,None),(0,'G','O'),(0,'C','invalid')]:
            with self.assertRaises(ValueError):
                self.line.issue(i,x,y)
        with self.assertRaises(ValueError):
            self.line.finish(None)
        self.line.issue(0,'G',None)
        with self.assertRaises(ValueError):
            self.line.issue(1,'G',None)
        with self.assertRaises(ValueError):
            self.line.finish(True)
        self.line.finish(200)
        with self.assertRaises(ValueError):
            self.line.issue(0,None,'C')
