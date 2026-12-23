"""Synthetic records check the post-run reconstruction independently of estimates."""
from copy import deepcopy
from itertools import product
import unittest

if __package__:
    from .reference56 import truth
else:
    from reference56 import truth


CASES = {
    'q1': ('outside', 'items', 'k', ['k'], None),
    'q2': ('inside', 'access', 'k', [True], None),
    'q3': ('inside', 'content', 'k', ['match', 'k'], None),
    'q4': ('peer', 'channel', 'k', ['peer', 'tx', 'store'], 'tx'),
    'q5': ('inside', 'content', 'v', ['copy', 'v'], None),
}


def pair(phase='q3', state='accept', initial=0, used=0):
    accounts = ['left', 'right']
    scope = dict(key=['session', 'boot', 'task', 'tx', 1, 'slot', 1],
                 part=1 if state == 'first' else 2, resource='k', accounts=accounts, nonce='request')
    journal = [[1, 'open', accounts[initial]]]
    if state in ('cancel', 'accept'):
        journal += [[2, 'propose', accounts[1-initial]], [3, state, accounts[1-initial]]]
    src, field, arg, result, channel = CASES[phase]
    operation = dict(source=src, field=field, arg=arg, page=['k', 'v'],
                     product=result.copy(), channel=channel)
    posting = dict(scope=deepcopy(scope), before=[2, 7], after=[2, 7], operation=operation)
    posting['after'][used] += 1
    return dict(scope=scope, journal=journal), posting


class ReferenceTests(unittest.TestCase):
    def test_all_operations_both_positions_and_all_order_histories(self):
        for phase, state, first, used in product(CASES, ('first', 'keep', 'cancel', 'accept'),
                                                range(2), range(2)):
            with self.subTest(phase=phase, state=state, first=first, used=used):
                order, posting = pair(phase, state, first, used)
                expected_match = (first == used) != (state == 'accept')
                self.assertEqual(truth(order, posting), 'q0' if expected_match else phase)

    def test_each_scope_field_binds_the_two_guests(self):
        for field, altered in (('nonce', 'old'), ('part', 1), ('resource', 'other'),
                               ('accounts', ['right', 'left']), ('accounts', ['left', 'left'])):
            order, posting = pair()
            posting['scope'][field] = altered
            self.assertRaises(ValueError, truth, order, posting)
        for i in range(7):
            order, posting = pair()
            posting['scope']['key'][i] = True if i in (4, 6) else 'sibling'
            self.assertRaises(ValueError, truth, order, posting)
        order, posting = pair(state='first')
        posting['scope']['part'] = True
        self.assertRaises(ValueError, truth, order, posting)

    def test_incomplete_or_inconsistent_journal(self):
        order, posting = pair()
        a, b, c = order['journal']
        for journal in ([], [a, b], [a, c, b], [a, b, c, c], [[True, 'open', 'left']],
                        [a, [2, 'propose', 'left'], c], [a, b, [3, 'cancel', 'left']],
                        [a, b, [3, 'pending', 'right']], [[1, 'open', 'stranger']]):
            self.assertRaises(ValueError, truth, dict(order, journal=journal), posting)
        first, posting = pair(state='first')
        self.assertRaises(ValueError, truth, dict(first, journal=order['journal']), posting)

    def test_ambiguous_or_malformed_balances(self):
        order, posting = pair()
        for changed in ([2, 7], [3, 8], [2, 9], [1, 8], [3, 6], [3], [3, 7.0], None):
            self.assertRaises(ValueError, truth, order, dict(posting, after=changed))
        self.assertRaises(ValueError, truth, order, dict(posting, before=[True, 7], after=[2, 7]))

    def test_even_matching_recipient_requires_valid_operation(self):
        for phase, field in product(CASES, ('source', 'field', 'arg', 'product', 'channel', 'page')):
            order, posting = pair(phase, used=1)
            posting['operation'][field] = 'foreign'
            self.assertRaises(ValueError, truth, order, posting)
        for phase, result in (('q2', [1]), ('q2', [False]), ('q4', ['peer', 'other', 'store']),
                              ('q5', ['copy', 'k']), ('q1', ['different']), ('q3', ['match', 'v'])):
            order, posting = pair(phase, used=1)
            posting['operation']['product'] = result
            self.assertRaises(ValueError, truth, order, posting)

    def test_extra_labels_and_missing_documents_are_rejected(self):
        order, posting = pair()
        self.assertRaises(ValueError, truth, dict(order, phase='q0'), posting)
        self.assertRaises(ValueError, truth, order, dict(posting, expected='q5'))
        self.assertRaises(ValueError, truth, None, posting)
        self.assertRaises(ValueError, truth, order, {})


if __name__ == '__main__':
    unittest.main()
