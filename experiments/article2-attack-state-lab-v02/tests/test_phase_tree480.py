import unittest
from itertools import permutations

from phase_tree480 import Branch, Generation, Recipient, first_read


class TestTree(unittest.TestCase):
    def test_orders_replay(self):
        for rule in ('tree','direct'):
            for events in permutations(('finish','a','a','b','wrong')):
                node=Branch(rule)
                for e in 'ab':
                    node.delegate(e)
                sent=False
                for j,e in enumerate(events):
                    ready=node.finish() if e=='finish' else node.confirm(e)
                    can_send={'finish','a','b'}<=set(events[:j+1])
                    self.assertEqual(ready,can_send and not sent)
                    sent|=ready
                self.assertTrue(sent)

    def test_nested_and_loss(self):
        top,sub=Branch(),Branch()
        a,b=object(),object()
        top.delegate(a)
        self.assertFalse(top.finish())
        sub.delegate(b)
        self.assertFalse(sub.finish())
        self.assertFalse(top.confirm(b))
        self.assertTrue(sub.confirm(b))
        self.assertFalse(top.reported)
        self.assertTrue(top.confirm(a))
        self.assertFalse(top.confirm(a))

    def test_counter_failure(self):
        node=Branch('counter')
        node.delegate(1)
        node.delegate(2)
        self.assertFalse(node.finish())
        self.assertFalse(node.confirm(1))
        self.assertTrue(node.confirm(1))

    def test_generation(self):
        r=Recipient()
        a,b=r.enter(7),r.enter(7)
        self.assertIsNone(r.remove(Generation(7)))
        self.assertIsNotNone(r.remove(a))
        self.assertIsNone(r.remove(a))
        self.assertTrue(r.active(b))
        self.assertEqual(first_read(True,'uncertain'),33)
        self.assertEqual(first_read(False,'uncertain'),33)
        self.assertEqual(first_read(True,'reset'),1)
        self.assertEqual(first_read(False,'reset'),32)

    def test_reject(self):
        node=Branch()
        node.delegate(1)
        with self.assertRaises(ValueError):
            node.delegate(1)
        self.assertFalse(node.finish())
        with self.assertRaises(ValueError):
            node.delegate(2)
        with self.assertRaises(ValueError):
            node.finish()
        with self.assertRaises(ValueError):
            Branch('invalid')
