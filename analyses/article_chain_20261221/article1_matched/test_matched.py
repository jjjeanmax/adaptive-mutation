from collections import Counter
from dataclasses import replace
from unittest import TestCase

import matched


class Comparison(TestCase):
    def setUp(self):
        self.base = matched.Trace(('e',), (200, 200, 200, 'done'), (1, 2, 3, 3))
        self.changed = matched.Trace(('e',), (410, 'renewed', 200, 200), (0, 0, 1, 2))
        self.group = {'static': ('a0', self.base), 'phase': ('aE', self.base),
                      'direct': ('aS', self.changed), 'linked': ('aS', self.changed)}

    def test_duplicates_not_independent_trials(self):
        result = matched.compare({('steady', 0, True): self.group})
        self.assertEqual(len(result['complete']), 1)
        self.assertEqual(sum(p['n'] for p in result['pairs']), 2)

    def test_no_completion_of_partial_group(self):
        self.group['phase'] = self.group['static']
        result = matched.compare({('steady', 0, True): self.group})
        self.assertFalse(result['complete'])
        self.assertEqual(sum(p['n'] for p in result['pairs']), 1)

    def test_disagreeing_repeat(self):
        self.group['direct'] = ('aS', self.base)
        with self.assertRaises(ValueError):
            matched.unique_actions(self.group)

    def test_inconsistent_lookup(self):
        self.group['phase'] = ('aE', replace(self.base, lookups=('s',)))
        with self.assertRaises(ValueError):
            matched.unique_actions(self.group)

    def test_missing_policy(self):
        del self.group['static']
        with self.assertRaises(ValueError):
            matched.unique_actions(self.group)

    def test_archive(self):
        result = matched.report()
        self.assertEqual(result['action_coverage'], {'1': 112, '2': 32, '3': 16})
        self.assertEqual(Counter((r['extra'], len(r['refreshed'])) for r in result['complete']),
                         {(True, 1): 8, (False, 1): 4, (True, 2): 4})
        for row in result['complete']:
            self.assertEqual(row['cumulative']['a0'], [1, 2, 3, 3])
            for action in ('aE', 'aS'):
                expected = ([1, 2, 3, 3] if action[1].lower() in row['refreshed']
                            else [0, 0, 1, 2])
                self.assertEqual(row['cumulative'][action], expected)
        self.assertEqual(Counter({(p['category'], p['changed']): p['n'] for p in result['pairs']}),
                         {(kind, act): n for act in ('aE', 'aS')
                          for kind, n in [('retained', 14), ('refreshed', 11), ('both_refreshed', 7)]})
