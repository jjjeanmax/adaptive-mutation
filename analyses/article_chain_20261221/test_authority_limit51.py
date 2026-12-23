"""Independently enumerate small instances of the role-wise exclusion limit."""
from collections import Counter
import itertools
import unittest

import authority_limit51 as limit


class ProjectionTest(unittest.TestCase):
    def setUp(self):
        self.groups = {}
        for role in ('q1','q2'):
            for match, size in ((False,2), (True,3)):
                pair = ('q0',role) if match else (role,'q0')
                self.groups[((role,1,match),)] = Counter({
                    ('clean',pair[0]): size, ('shared_error',pair[1]): size})

    def test_balance_is_checked_per_prefix(self):
        self.assertEqual(limit.paired(self.groups), {'q1':5,'q2':5})
        self.groups[(('q1',1,True),)]['clean','q0'] += 1
        with self.assertRaises(ValueError):
            limit.paired(self.groups)

    def test_caps_share_routine_errors(self):
        for shared, per_kind in itertools.product(range(6), repeat=2):
            caps = dict(q0=shared, q1=per_kind, q2=per_kind)
            best = 0
            for choices in itertools.product(range(3), repeat=len(self.groups)):
                charge = Counter()
                for (prefix, rows), choice in zip(self.groups.items(), choices):
                    if choice:
                        charge['q0' if choice==1 else prefix[-1][0]] += sum(rows.values())//2
                if all(charge[q] <= caps[q] for q in caps):
                    best = max(best, sum(charge.values()))
            self.assertEqual(limit.best_at_cap(self.groups,{q:20*v+19 for q,v in caps.items()}),best)

    def test_late_revocation_does_not_change_past_truth(self):
        self.assertTrue(limit.mandatory('withdraw',2))
        self.assertFalse(limit.mandatory('withdraw_late',2))
        self.assertFalse(limit.mandatory('stale',1))
        self.assertTrue(limit.mandatory('stale',2))


if __name__ == '__main__':
    unittest.main()
