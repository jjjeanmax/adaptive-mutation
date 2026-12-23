"""Artificial examples only; no real records are needed for these tests."""
from decimal import Decimal
import json
from unittest import TestCase
import offer as o


def case(start, *events, value='10'):
    return (start, Decimal(value), [(start, o.CREATED), *events])


def flags(group):
    return {'s': {k: (False, False) for k in group}}


class OfferTests(TestCase):
    def test_strict_at_creation_outcome_and_close(self):
        rows = {'x': case(2, (4, o.RETURN), (5, o.ACCEPT)),
                'y': case(1, (4, 'O_Cancelled')), 'z': case(4)}
        early, available = o.prefix(rows, 4)
        self.assertEqual(set(early), {'x', 'y'})
        self.assertEqual(o.predict(available), (None, 'y', 'x', None, None))
        self.assertEqual(o.predict(o.prefix(rows, 5)[1])[-1], 'x')
        self.assertEqual(o.predict(o.prefix(rows, 6)[1])[0], 'z')

    def test_order_and_time_ties(self):
        a = case(1, (2, 'O_Sent (test)'))
        for rows in ({'x': a, 'y': a}, {'y': a, 'x': a}):
            self.assertEqual(o.predict(o.prefix(rows, 3)[1]), (None,)*5)
        self.assertEqual(o.predict({}), (None,)*5)

    def test_cohort_chosen_at_cut(self):
        group = {'x': case(1, (4, o.RETURN)), 'y': case(2, value='10.00'),
                 'z': case(4, value='20')}
        result = o.assess({'s': group}, flags(group), o.RETURN)
        self.assertEqual(result['cohorts']['equal']['cases'], 1)
        self.assertEqual(result['cohorts']['equal']['same_as_target'], 1)
        group['z'] = case(3, value='20')
        result = o.assess({'s': group}, flags(group), o.RETURN)
        self.assertEqual(result['cohorts']['equal']['cases'], 0)
        self.assertEqual(result['cohorts']['any_equal_pair']['cases'], 1)

    def test_labels_and_future_events_excluded(self):
        group = {'x': case(1, (2, o.RETURN), (4, o.ACCEPT)), 'y': case(2)}
        changed = dict(group, y=case(2, (4, o.RETURN), (5, 'O_Cancelled')))
        f = flags(group)
        a = o.assess({'s': group}, f, o.ACCEPT)['cohorts']['equal']
        f['s']['y'] = True, True
        b = o.assess({'s': changed}, f, o.ACCEPT)['cohorts']['equal']
        self.assertNotEqual(a['flags'], b['flags'])
        self.assertEqual(a['rules'], b['rules'])
        self.assertEqual(a['rules']['returned'], [1, 0, 0])

    def test_two_first_numbers_or_missing_endpoint(self):
        x = case(1, (2, o.RETURN))
        group = {'x': x, 'y': x}
        self.assertEqual(o.assess({'s': group}, flags(group), o.RETURN)['tied'], 1)
        self.assertEqual(o.assess({'s': group}, flags(group), o.ACCEPT)['missing'], 1)

    def test_missed_target_kept(self):
        group = {'x': case(1), 'y': case(1), 'z': case(2, (2, o.RETURN))}
        info = o.assess({'s': group}, flags(group), o.RETURN)['cohorts']['equal']
        self.assertEqual(info['absent'], 1)
        self.assertEqual(info['cases'], 1)

    def test_event_clocks(self):
        self.assertEqual(o.stamp({'time:timestamp': '2020-01-03T02:03:04.007+02:00'}),
                         o.stamp({'time:timestamp': '2020-01-03T00:03:04.007Z'}))
        with self.assertRaises(ValueError):
            o.stamp({'time:timestamp': '2020-01-03T00:03:04'})

    def test_recorded_counts(self):
        data = json.loads(o.SAVED.read_bytes())
        o.check(data)
        a = data['results'][o.ACCEPT]['cohorts']['equal']
        self.assertEqual(a['rules']['returned'], [2148, 0, 456])
        self.assertEqual(a['flags']['Selected'], [2604, 0, 0])
        a['rules']['returned'][0] += 1
        with self.assertRaises(ValueError):
            o.check(data)
