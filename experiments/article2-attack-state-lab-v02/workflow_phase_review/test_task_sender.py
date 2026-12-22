"""Offline examples. No process access, live collection or incident labels."""
import unittest

from .task_sender import Message, bind


class SenderTests(unittest.TestCase):
    def setUp(self):
        self.mapping = {'a': 'one', 'b': 'two'}
        self.receipts = [Message('x', 'read', 'a', 1), Message('y', 'read', 'b', 1),
                         Message('x', 'use', 'a', 3), Message('y', 'use', 'a', 4)]

    def test_decide_each_transaction_at_its_own_prefix(self):
        early = bind(['x', 'y'], self.mapping, self.receipts, 4)
        self.assertEqual(early, {'x': ('one', 'same_sender'), 'y': (None, 'incomplete')})
        later = bind(['x', 'y'], self.mapping, self.receipts, 5)
        self.assertEqual(later, {'x': ('one', 'same_sender'), 'y': (None, 'different_sender')})

    def test_registry_is_a_trust_assumption(self):
        swapped = {'a': 'two', 'b': 'one'}
        result = bind(['x', 'y'], swapped, self.receipts, 5)
        self.assertEqual(result['x'], ('two', 'same_sender'))
        self.assertEqual(result['y'], (None, 'different_sender'))

    def test_incomplete_or_conflicting_provenance(self):
        ambiguous = {'a': 'one', 'b': 'one'}
        self.assertEqual(bind(['x', 'y'], ambiguous, self.receipts, 5)['x'],
                         (None, 'ambiguous_roster'))
        late = self.receipts + [Message('unregistered', 'use', 'a', 6)]
        self.assertEqual(bind(['x', 'y'], self.mapping, late, 6)['x'], ('one', 'same_sender'))
        self.assertEqual(bind(['x', 'y'], self.mapping, late, 7)['x'],
                         (None, 'foreign_transaction'))
