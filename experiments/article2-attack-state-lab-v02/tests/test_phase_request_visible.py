"""Visible-only prediction, independent replay of deletions, and stream isolation."""
from itertools import product
import unittest

from phase_request_history import ALL
from phase_request_series import Link
from phase_request_series_boundary import History
from phase_request_recurrence import Receiver as Complete, Model
from phase_request_recovery import Missing, Receiver as Bound
from phase_request_visible import Receiver, Estimate
from test_phase_request_recurrence import fitted, item, put, freq, Parent
from test_phase_request_recovery import alternating, group


def recurrence_only():
    # For single-method histories visiting >=2 services, only recurrence
    # determines the label. Dropping the last copy must change the answer.
    keys = [(((0, size, objects, hosts),), ())
            for size in range(2, 5) for objects in range(2, size+1)
            for hosts in range(2, objects+1)]
    parent = Parent([{k: freq(15, 10) for k in keys}, {}, {}], [500000]*3)
    split = {(k, r): freq(15, 0) if r else freq(0, 10)
             for k in keys for r in (False, True)}
    return fitted()[0], Model(parent, split, 500000)


def brute(model, histories, current, bound):
    """Retain the complete visible trace for each order; no incremental state."""
    def infer(history):
        repeated = any((old.service, old.query.resource) ==
                       (current.service, current.query.resource) for old in history)
        h = History()
        for call in (*history, current):
            h = h.append(call)
        return model.infer(h, repeated)

    mask = 0
    variants = set()
    for history in histories:
        mask |= infer(history)
        if len(history) < 2:
            variants.add(ALL)
        else:
            for i in (len(history)-1, len(history)-2):
                variants.add(infer(history[:i]+history[i+1:]))
    if bound.bit_count() == 1:
        return Estimate(bound, bound, bound)
    visible = mask if mask.bit_count() == 1 and mask & bound else bound
    stable = visible if variants == {visible} else bound
    return Estimate(bound, visible, stable)


class TestVisible(unittest.TestCase):
    def test_complete_replays_exactly_and_group_order_is_immaterial(self):
        for models in (fitted(), alternating(), recurrence_only()):
            rows = (
                ((item(0), item(1, 2)), (Link('1','a'), Link('0','a'))),
                ((item(2), item(3, 2, method='POST', key='b')),
                 (Link('2','b'), Link('3','c'))),
                ((item(4, 1, key='c'),), (Link('4','c'),)))
            expected = Complete(*models)
            for_order = [Receiver(*models) for _ in range(4)]
            for t, (calls, links) in enumerate(rows):
                values = group(expected, t, calls, links)
                for obs, (a,b) in zip(for_order, product((1,-1), repeat=2), strict=True):
                    result = group(obs, t, calls[::a], links[::b])[::a]
                    self.assertEqual(result, tuple(Estimate(v,v,v) for v in values))

    def test_missing_current_and_no_future_links(self):
        # Both tied calls must use only the last closed group.
        for reverse in (False, True):
            obs = Receiver(*recurrence_only())
            put(obs, 0, item(0))
            order = -1 if reverse else 1
            g = (Missing('1','a'), item(2, 2))
            expected = (Estimate(ALL, ALL, ALL), Estimate(2, 2, 2))
            self.assertEqual(obs.begin(1, g[::order], complete=True)[::order], expected)
            self.assertTrue(obs.finish((Link('1','new'), Link('2','a'))))
            self.assertEqual(put(obs, 2, item(3, 2, key='new')), (Estimate(ALL,1,ALL),))

    def test_two_prior_calls_required_for_stability(self):
        obs = Receiver(*recurrence_only())
        group(obs, 0, (Missing('0','a'),), (Link('0','a'),))
        put(obs, 1, item(1))
        self.assertEqual(put(obs, 2, item(2, 2)), (Estimate(ALL,2,ALL),))
        self.assertEqual(put(obs, 3, item(3, 3)), (Estimate(ALL,2,2),))

    def test_deleting_last_or_penultimate_copy_changes_recurrence(self):
        for last_two, stable in (((2,3),ALL), ((3,2),ALL), ((2,2),1)):
            obs = Receiver(*recurrence_only())
            group(obs, 0, (Missing('0','a'),), (Link('0','a'),))
            for t, h in enumerate((1, *last_two), 1):
                put(obs, t, item(t, h))
            self.assertEqual(put(obs, 4, item(4, 2)), (Estimate(ALL,1,stable),))

    def test_prior_copy_outside_window_survives_two_marked_losses(self):
        obs = Receiver(*recurrence_only())
        put(obs, 0, item(0, 2))
        group(obs, 1, (Missing('1','a'),), (Link('1','b'),))
        put(obs, 2, item(2, 1, key='b'))
        group(obs, 3, (Missing('3','b'),), (Link('3','c'),))
        put(obs, 4, item(4, 3, key='c'))
        put(obs, 5, item(5, 2, key='c'))
        self.assertEqual(put(obs, 6, item(6, 2, key='c')), (Estimate(ALL,1,1),))

    def test_deletion_must_recompute_service_diversity(self):
        obs = Receiver(*recurrence_only())
        group(obs, 0, (Missing('0','a'),), (Link('0','a'),))
        put(obs, 1, item(1))
        put(obs, 2, item(2, 2))
        # Deleting item 2 would eliminate the second service.
        self.assertEqual(put(obs, 3, item(3)), (Estimate(ALL,1,ALL),))

    def test_same_object_on_other_lineage_is_not_a_repeat(self):
        obs = Receiver(*recurrence_only())
        put(obs, 0, item(0, 3, key='other'))
        group(obs, 1, (Missing('1','a'),), (Link('1','a'),))
        put(obs, 2, item(2, 1))
        put(obs, 3, item(3, 2))
        self.assertEqual(put(obs, 4, item(4, 3)), (Estimate(ALL,2,2),))

    def test_compared_to_brute_force_with_ties_and_two_gaps(self):
        for models in (recurrence_only(), alternating()):
            for methods in product(('GET','POST'), repeat=4):
                obs, control = Receiver(*models), Bound(*models)
                traces = [()]
                rows = ((item(0, 1, method=methods[0]), Missing('1','a')),
                        (item(2, 1, method=methods[1]), item(3, 2, method=methods[2])),
                        (item(4, 3, method=methods[3]), Missing('5','a')),
                        (item(6, 1), item(7, 1, obj=3, method='POST')),
                        (item(8, 2),), (item(9, 3, method='POST'),), (item(10, 1),))
                for t, calls in enumerate(rows):
                    links = tuple(Link(c.request if isinstance(c, Missing) else
                                       c.query.request, 'a') for c in calls)
                    bound = group(control, t, calls, links)
                    actual = group(obs, t, calls[::-1], links)[::-1]
                    for c, result, b in zip(calls, actual, bound, strict=True):
                        if isinstance(c, Missing):
                            self.assertEqual(result, Estimate(ALL, ALL, ALL))
                        else:
                            self.assertEqual(result, brute(models[1], traces, c, b))
                    kept = tuple(c for c in calls if not isinstance(c, Missing))
                    traces = [prior + order for prior in traces for order in {kept, kept[::-1]}]

    def test_incomplete_group_or_invalid_link_stops_output(self):
        for missing in (True, False):
            obs = Receiver(*recurrence_only())
            put(obs, 0, item(0))
            if missing:
                self.assertEqual(obs.begin(1, (item(1, 2),), complete=False),
                                 (Estimate(ALL,ALL,ALL),))
            else:
                obs.begin(1, (item(1, 2),), complete=True)
                self.assertFalse(obs.finish((Link('different', 'a'),)))
            self.assertFalse(obs.valid)
            self.assertEqual(obs.begin(2, (item(2, 2),), complete=True),
                             (Estimate(ALL,ALL,ALL),))

    def test_tied_histories_may_disagree_if_one_order_looks_decisive(self):
        one = (((0,2,2,2),),())
        crossed = (((1,1,1,1),(0,1,1,1)),(1,))
        parent = Parent([{one:freq(10,0), crossed:freq(0,10)},{},{}],[500000]*3)
        models = fitted()[0], Model(parent, {}, 500000)
        pair = (item(1), item(2, 2, method='POST'))
        last = item(3, 3)
        branches = [brute(models[1], [order], last, ALL).visible
                    for order in (pair,pair[::-1])]
        self.assertEqual(set(branches), {1,2})
        for order in (pair,pair[::-1]):
            obs = Receiver(*models)
            group(obs, 0, (Missing('0','a'),), (Link('0','a'),))
            put(obs, 1, *order)
            result, = put(obs, 2, last)
            self.assertTrue(result.bound.bit_count()>1)
            self.assertEqual(result.visible, result.bound)
            self.assertEqual(result.stable, result.bound)

    def test_renaming_and_time_shifts_do_not_change_forecasts(self):
        expected = []
        for k, services, shift, key in (
            (0,(1,2,3),0,'a'), (73,(32,1,9),58171,'opaque')
        ):
            obs = Receiver(*recurrence_only())
            group(obs, shift, (Missing(str(k),key),), (Link(str(k),key),))
            values = []
            for t, h in enumerate((0,1,2,1,1,0), 1):
                call = item(k+t, services[h], obj=k, key=key)
                values.append(put(obs, shift+t, call)[0])
            self.assertTrue(any(x.stable != x.bound for x in values))
            expected.append(values)
        self.assertEqual(expected[0],expected[1])
