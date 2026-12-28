"""Independent checks for BPI 263, without files containing personal data."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from itertools import permutations, product
import json
import unittest

from bpi263 import (APPROVAL, CANCEL, Event, FILE, GOODS, INVOICE, PRICE, QUANTITY,
                    collect, pairs, personal, points, summarize_item)


def event(t, kind=INVOICE, actor='A', amount='10'):
    return Event(datetime(2025, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=t),
                 kind, actor, amount)


def possible(rows, at):
    """Assign each demand to one strictly earlier receipt by enumeration."""
    goods = [e.time for e in rows if e.kind == GOODS and e.time < at]
    need = [e.time for e in rows if (e.kind == CANCEL and e.time < at)
            or (e.kind == INVOICE and e.time <= at)]
    return any(all(x < y for x, y in zip(assigned, need))
               for assigned in permutations(goods, len(need)))


class BPI(unittest.TestCase):
    def test_pseudonyms(self):
        for value in (None, '', 'NONE', 'UNKNOWN', 'batch_34', 'user_00',
                      'user_5 ', ' admin', 'user_5.1'):
            self.assertEqual(personal(value, value), '')
        self.assertEqual(personal('user_5', 'user_6'), '')
        self.assertEqual(personal('user_005', 'user_005'), 'user_005')

    def test_no_bridging(self):
        rows = [event(i, actor=k) for i, k in enumerate(('A', 'B', 'A', '', 'A'))]
        self.assertEqual([x for x, _, _ in pairs(rows)],
                         ['different', 'different', 'not_personal', 'not_personal'])
        rows = [event(i) for i in [3, 1, 2, 2, 0]]
        self.assertEqual([x for x, _, _ in pairs(rows)], ['same', 'tied', 'tied'])
        self.assertEqual(summarize_item(rows, True)[0]['within_tied_times'], 1)

    def test_ties_and_repeats(self):
        rows = [event(1), event(2), event(1, APPROVAL), event(2, APPROVAL)]
        for order in permutations(rows):
            _, result = summarize_item(order, True)
            self.assertEqual(result[0][-1]['approval'], {'tied_only'})
        rows += [event(0, APPROVAL), event(1.75, APPROVAL, 'B')]
        _, result = summarize_item(rows, True)
        self.assertEqual(result[0][-1]['approval'],
                         {'between', 'other_user', 'marker_already_present'})

    def test_check_prefix_against_exhaustive_assignment(self):
        for kinds in product((INVOICE, GOODS, CANCEL), repeat=5):
            rows = [event(i // 2, k) for i, k in enumerate(kinds)]
            for p in points(rows):
                self.assertEqual(p.feasible, possible(rows, p.event.time), kinds)

    def test_joint_demand_and_identical_history(self):
        rows = [event(0, GOODS), event(1, GOODS), event(2), event(3, PRICE, 'B'),
                event(4, QUANTITY, 'B'), event(5)]
        _, result = summarize_item(rows, True)
        groups, flags = result[0][-2:]
        self.assertIn('assigned_same_goods_value', groups)
        self.assertIn('between', flags['terms'])
        self.assertNotIn('between', flags['approval'])
        self.assertNotIn('assigned', summarize_item(rows, False)[1][0][2])
        self.assertNotIn('assigned', summarize_item(rows[1:], True)[1][0][2])
        self.assertNotIn('assigned', summarize_item(rows + [event(3, CANCEL)], True)[1][0][2])
        extra = rows + [event(3, GOODS)]
        self.assertNotIn('assigned_same_goods', summarize_item(extra, True)[1][0][2])
        self.assertEqual(result, summarize_item(rows + [event(6, CANCEL)], True)[1])

    def test_other_positions(self):
        rows = [event(1), event(3)]
        _, result = summarize_item(rows, True)
        for count in (1, 2):
            counts = defaultdict(Counter)
            actions = Counter({('A', rows[0].time): 1, ('A', rows[1].time): count})
            collect(result, counts, defaultdict(Counter), actions)
            self.assertEqual(counts['isolated']['pairs'], int(count == 1))
            self.assertEqual(counts['all']['pairs'], 1)

    def test_aggregate_consistency(self):
        groups = json.loads(FILE.read_text(encoding='utf8'))['groups']
        for group in groups.values():
            self.assertLessEqual(group['items'], group['pairs'])
            self.assertLessEqual(group.get('approval_between', 0),
                                 group.get('any_revision_between', 0))
            self.assertLessEqual(group.get('any_revision_between', 0), group['pairs'])
        chain = ['all', 'assigned', 'assigned_same_goods', 'assigned_same_goods_value',
                 'assigned_same_goods_value_isolated']
        for first, last in zip(chain, chain[1:]):
            self.assertLessEqual(groups[last]['pairs'], groups[first]['pairs'])


if __name__ == '__main__':
    unittest.main()
