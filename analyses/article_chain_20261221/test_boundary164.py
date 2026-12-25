"""Tests of causal inputs. No archive or actual request is required."""
import unittest
from types import SimpleNamespace
import boundary164 as b
from phase_request_series import Intake, Query, Link


def item(n, key='a', method='GET', service=1, resource=0):
    return Intake(Query(str(n), key, resource, method), service)


def apply(history, calls, masks, after=None):
    links = tuple(Link(x.query.request, (after or {}).get(x.query.request, x.query.before))
                  for x in calls)
    b.commit(history, calls, masks, links[::-1])


class TestBoundary(unittest.TestCase):
    def receiver(self):
        def infer(path, repeated):
            self.assertTrue(path.state.diverse)
            return 8 if repeated else 4
        return SimpleNamespace(paths={}, objects={}, fitted=SimpleNamespace(infer=infer))

    def test_return_requires_a_change_of_active_phase_and_object(self):
        h = {}
        apply(h, (item(1),), (2,))
        fact = b.inspect(None, h, (item(2),), (8,))[0]
        self.assertTrue(fact.changed)
        self.assertFalse(fact.possible)
        apply(h, (item(3, resource=1),), (8,))
        for mask in (1, 8, 63, 24):
            self.assertFalse(b.inspect(None, h, (item(4),), (mask,))[0].possible)
        for arg in (dict(method='POST'), dict(service=2), dict(resource=8), dict(key='b')):
            self.assertFalse(b.inspect(None, h, (item(4, **arg),), (2,))[0].possible)
        got = b.inspect(None, h, (item(4),), (2,))[0]
        self.assertTrue(got.certain)
        self.assertEqual(got.answers(1), dict(base=2, simultaneous=2, widen=3, replace=1, no_anchor=3))

    def test_anchor_ambiguity_prevents_forcing_a_label(self):
        h = {}
        apply(h, (item(1), item(2, resource=1)), (2, 8))
        fact = b.inspect(None, h, (item(3),), (2,))[0]
        self.assertTrue(fact.possible)
        self.assertFalse(fact.certain)
        self.assertEqual(fact.answers(1)['replace'], 2)
        self.assertEqual(fact.answers(1)['widen'], 3)

    def test_closed_rotation_commits_in_lineage_order(self):
        h = {}
        apply(h, (item(1, 'b', resource=3), item(2)), (8, 2), {'1':'c', '2':'b'})
        self.assertEqual(set(h), {'c'})
        self.assertTrue(b.inspect(None, h, (item(3, 'c'),), (2,))[0].certain)

    def test_other_keys_same_time_do_not_affect_estimate(self):
        calls = (item(1), item(2, 'b', service=2))
        left, right = b.inspect(None, {}, calls, (2, 1))
        self.assertFalse(left.solo or left.same_key or right.same_key)
        self.assertEqual((left.union, right.union), (2, 1))

    def test_counterfactual_order_uses_history_and_is_permutation_invariant(self):
        receiver = self.receiver()
        receiver.objects['a'] = {(1, 0)}
        calls = (item(1), item(2, service=2))
        out = b.inspect(receiver, {}, calls, (2, 1))
        self.assertEqual(out, b.inspect(receiver, {}, calls[::-1], (1, 2))[::-1])
        self.assertEqual([x.union for x in out], [10, 5])
        self.assertEqual(receiver.paths, {})
        self.assertEqual(receiver.objects, {'a':{(1, 0)}})

    def test_same_object_in_peer_is_repeated_only_in_hypothetical_order(self):
        receiver = self.receiver()
        receiver.fitted.infer = lambda path, repeated: 8 if repeated else 4
        calls = (item(1), item(2, method='POST'))
        out = b.inspect(receiver, {}, calls, (2, 2))
        self.assertEqual([x.base for x in out], [2, 2])
        self.assertEqual([x.union for x in out], [10, 10])


if __name__ == '__main__':
    unittest.main()
