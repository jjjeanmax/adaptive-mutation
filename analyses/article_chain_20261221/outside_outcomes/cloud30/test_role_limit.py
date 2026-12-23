from fractions import Fraction
from itertools import product
import json
import random
import unittest

import past_role
import role_limit


def brute(pairs):
    n, m = map(sum, zip(*pairs))
    best = Fraction(0)
    for choices in product(range(3), repeat=len(pairs)):
        x, y = zip(*pairs)
        def count(values, choice):
            return sum(v for v, c in zip(values, choices) if c == choice)
        if 20*count(x, 1) <= n and 20*count(y, 0) <= m:
            best = max(best, min(Fraction(count(x, 0), n), Fraction(count(y, 1), m)))
    return best


class Limits(unittest.TestCase):
    def test_compare_to_enumeration(self):
        rng = random.Random(42)
        for i in range(50):
            pairs = [(rng.randrange(10, 70), 0), (0, rng.randrange(10, 70))]
            pairs.extend((rng.randint(1, 4), rng.randint(1, 4)) for _ in range(i % 5 + 1))
            result = role_limit.solve(role_limit.frequency(pairs))
            self.assertEqual(Fraction(result['limit']), brute(pairs))

    def test_budget_equality(self):
        for n in (19, 20):
            got = role_limit.solve([[n-1, 0, 1], [0, n-1, 1], [1, 1, 1]])
            self.assertEqual(sum(got['errors']), int(n == 20))
        with self.assertRaises(ValueError):
            role_limit.solve([[0, 9, 1]])

    def test_counts(self):
        raw = json.loads(role_limit.DATA.read_text(encoding="utf-8"))
        table = role_limit.evaluate(raw)
        self.assertEqual(sum(r['feasible'] for r in table.values()), 5)
        self.assertEqual(table['aws.operation.fixed']['limit'], '462/683')
        self.assertEqual(table['aws.history.fixed']['limit'], '187/208')
        self.assertEqual(table['azure.uri.fixed']['limit'], '25/34')
        for key, row in table.items():
            for n, c, e, u in zip(row['total'], row['correct'], row['errors'], row['ambiguous']):
                self.assertEqual(n, c+e+u)
                self.assertLessEqual(20*e, n)
            if key.endswith('.shared'):
                self.assertFalse(row['feasible'])


class Past(unittest.TestCase):
    def test_ties(self):
        for clean in (True, False):
            for pair in [(0, 0), (4, 4)]:
                self.assertEqual(past_role.predict(pair, clean), 2)
            self.assertEqual(past_role.predict((0, 4), clean), 1)
        self.assertEqual(past_role.predict((4, 1)), 0)
        self.assertEqual(past_role.predict((4, 1), True), 2)

    def test_cut_end_of_day_and_frozen(self):
        def event(day, key, role):
            return day*86400, ((), key, (key, True, False)), role
        start = [event(1, 'a', 'attacker')]*21 + [event(2, 'a', 'staff')]*20
        with self.assertRaises(ValueError):
            past_role.freeze(start)
        future = [event(3, 'a', 'staff')]*3 + [event(4, 'b', 'staff')]*8
        data = past_role.freeze(start + [event(2, 'a', 'attacker')] + future)
        self.assertEqual(data['train'], [22, 20])
        self.assertEqual(data['train_days_with_records'], 2)
        self.assertEqual(data['patterns'], [[0, 1, 1, 0, 2, 2, 2, 2, 1, 8],
                                            [1, 0, 0, 0, 0, 0, 2, 2, 1, 3]])
        changed = past_role.freeze(start + [event(2, 'a', 'attacker')]
                                   + [event(3, 'a', 'attacker')]*3)
        self.assertEqual(changed['patterns'][0][:-2], data['patterns'][1][:-2])
        self.assertIsNone(changed['after_scoring']['min_gap_seconds'])
        mixed = past_role.freeze(start + future + [event(5, 'a', 'attacker')])
        self.assertEqual(mixed['after_scoring']['min_gap_seconds'], 2*86400)
        self.assertEqual(mixed['after_scoring']['mixed_both_periods'], 1)

    def test_aggregate(self):
        raw = json.loads(past_role.SNAPSHOT.read_text(encoding="utf-8"))
        table = past_role.evaluate(raw)
        self.assertEqual(raw['train'], [3714, 261])
        self.assertEqual(table['all']['totals'], [51, 630])
        check = raw['after_scoring']
        self.assertEqual((check['test_groups'], check['previously_mixed'],
                          check['mixed_in_test'], check['mixed_both_periods']), (77, 6, 1, 0))
        self.assertEqual(check['min_gap_seconds'], 76515)
        self.assertEqual(set(check['mixed_test_scores']), set(past_role.RULES))
        for scores in check['mixed_test_scores'].values():
            self.assertEqual(scores, [[3, 0, 0], [0, 3, 0]])
        self.assertEqual(table['shared_in_past']['totals'], [7, 79])
        self.assertEqual(table['all']['scores']['history'][1], [108, 228, 294])
        for batch in table.values():
            for key, rules in [('majority', ('op', 'history')), ('clean', ('op_clean', 'history_clean'))]:
                for i, t in enumerate(batch['transitions'][key]):
                    self.assertEqual(list(map(sum, t)), batch['scores'][rules[0]][i])
                    self.assertEqual(list(map(sum, zip(*t))), batch['scores'][rules[1]][i])
            for scores in batch['scores'].values():
                self.assertEqual(list(map(sum, scores)), batch['totals'])
                self.assertFalse(all(c*5 >= 4*n and e*20 <= n
                                     for (c, e, _), n in zip(scores, batch['totals'])))
