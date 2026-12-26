"""Use anonymous toy streams to test the feasible-history projection."""
import unittest
from itertools import product, permutations

from predict_votes191 import Event, DocumentVotes


def batch(kind, action, ref):
    return (Event(str(ref), kind, action),)


def advance(model, t, action, kind='claim'):
    return model.settle('A', t, batch('' if action == 'use' else kind, action, t),
                        complete=True)


class VoteTests(unittest.TestCase):
    def test_return_and_new_submission(self):
        x = DocumentVotes('A')
        for i, action in enumerate(('submit', 'vote', 'reject', 'return', 'submit', 'finish')):
            advance(x, i, action)
        self.assertEqual(advance(x, 6, 'use'), (('claim', False),))

    def test_distinct_uses_and_roles(self):
        x = DocumentVotes('A')
        for i, action in enumerate(('submit', 'vote', 'finish')):
            advance(x, i, action)
        self.assertEqual(advance(x, 3, 'use'), (('claim', True),))
        for i, action in enumerate(('submit', 'finish'), 4):
            advance(x, i, action, 'advance')
        self.assertEqual(advance(x, 6, 'use'), (('advance', False),))
        self.assertEqual(advance(x, 7, 'use'), ())
        self.assertEqual(x.reason, 'contradiction')

    def test_shared_class_can_have_two_vote_states(self):
        x = DocumentVotes('A')
        for i, action in enumerate(('submit', 'submit', 'vote', 'finish', 'finish')):
            advance(x, i, action)
        for i in (5, 6):
            self.assertEqual(advance(x, i, 'use'), (('claim', False), ('claim', True)))

    def test_vote_stays_bound_to_the_kind(self):
        x = DocumentVotes('A')
        for i, action in enumerate(('submit', 'vote', 'finish')):
            advance(x, i, action)
        advance(x, 3, 'submit', 'advance')
        advance(x, 4, 'finish', 'advance')
        # A Cartesian product of the two projections adds impossible explanations.
        self.assertEqual(advance(x, 5, 'use'), (('advance', False), ('claim', True)))

    def test_no_transfer_from_parent_or_another_scope(self):
        from predict_votes191 import predict
        from prepare129 import Event as Source
        events = [Source(i, str(i), action, 'STAFF MEMBER', '') for i, action in enumerate((
            'Permit SUBMITTED by EMPLOYEE', 'Permit APPROVED by BUDGET OWNER',
            'Declaration SUBMITTED by EMPLOYEE', 'Declaration FINAL_APPROVED by SUPERVISOR',
            'Request Payment'))]
        (_, (parent, normal, _, _), _), = predict('x', events)
        self.assertEqual(parent, (('claim', True),))
        self.assertEqual(normal, (('claim', False),))

    def test_same_second_and_no_retrospective_update(self):
        for order in permutations((Event('A', 'claim', 'finish'), Event('B', '', 'use'))):
            x = DocumentVotes('A')
            advance(x, 0, 'submit')
            self.assertEqual(x.settle('A', 1, order, complete=True), ())
            self.assertIsNone(x.reason)
            self.assertEqual(advance(x, 2, 'use'), ())
            self.assertEqual(x.reason, 'contradiction')

    def test_missing_and_invalid_records(self):
        for scope, at, event, complete in [
                ('A', 1, Event('a', 'claim', 'vote'), False),
                ('B', 1, Event('a', 'claim', 'vote'), True),
                ('A', 1, Event('0', 'claim', 'vote'), True),
                ('A', 1, Event('a', 'claim', 'use'), True),
                ('A', 0, Event('a', 'claim', 'vote'), True)]:
            x = DocumentVotes('A')
            advance(x, 0, 'submit')
            self.assertEqual(x.settle(scope, at, (event,), complete=complete), ())
            self.assertIsNotNone(x.reason)
            advance(x, 2, 'finish')
            self.assertEqual(advance(x, 3, 'use'), ())

    def test_never_sample_when_over_budget(self):
        x = DocumentVotes('A', limit=1)
        for i, action in enumerate(('submit', 'submit', 'vote', 'finish')):
            advance(x, i, action)
        self.assertEqual(x.reason, 'limit')
        self.assertEqual(advance(x, 4, 'use'), ())

    def test_named_documents_exhaustive(self):
        # Two identified submissions. Enumerate every assignment of each
        # subsequent event to a named submission, without count compression.
        transitions = {
            'vote': {'open': 'marked'},
            'finish': {'open': 'ready', 'marked': 'signed'},
            'reject': dict.fromkeys(('open', 'marked', 'ready', 'signed', 'used'), 'closed'),
            'use': {'ready': 'used', 'signed': 'used'},
        }
        for actions in product(transitions, repeat=5):
            x = DocumentVotes('A')
            advance(x, 0, 'submit')
            advance(x, 1, 'submit')
            states = {('open', 'open')}
            for i, action in enumerate(actions, 2):
                children, answers = set(), set()
                for state in states:
                    for j, current in enumerate(state):
                        if current in transitions[action]:
                            new = list(state)
                            new[j] = transitions[action][current]
                            children.add(tuple(new))
                            if action == 'use':
                                answers.add(('claim', current == 'signed'))
                states = children
                self.assertEqual(set(advance(x, i, action)), answers, actions)
                self.assertEqual(x.reason is None, bool(states), actions)


if __name__ == '__main__':
    unittest.main()
