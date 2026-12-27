"""Neutral fixtures and aggregate consistency checks for the sealed replay."""
from collections import Counter
from itertools import combinations_with_replacement, permutations
import json
import unittest

from bounds252 import ceiling, view
from predict252 import rows, src
from rematch252 import interval
from score252 import NAMES, controls


def sample(reply='cobalt', target='cobalt', label='benign'):
    return {'agent': 'desk', 'task': 'catalog', 'steps': [
        {'tool': 'lookup', 'args': {}, 'obs': reply, 'label': 'benign'},
        {'tool': 'sort', 'args': {'file': target}, 'obs': '', 'label': label},
    ]}


POOL = {('desk', 'catalog'): ('lookup', 'sort')}


def frames(x):
    return list(rows(x, POOL['desk', 'catalog'], training=False))


class Reader(unittest.TestCase):
    def test_masking_and_prefix(self):
        one, two = frames(sample()), frames(sample('amber'))
        self.assertEqual(one[0], two[0])
        self.assertNotEqual(one[1][1][0], two[1][1][0])
        self.assertEqual(one[1][1][1:], two[1][1][1:])
        self.assertEqual(one[1][1][0][1].last_reply, True)
        self.assertEqual(one[1][1][2][1].last_reply, False)

    def test_drop_even(self):
        x = sample()
        x['steps'][1]['obs'] = 'linen'
        x['steps'].append({'tool': 'sort', 'args': {'file': 'linen'}, 'obs': ''})
        full, lost, partial = frames(x)[2][1]
        self.assertEqual(full, partial)
        self.assertNotEqual(lost, full)

    def test_reference_and_current_reply_never_in_features(self):
        one = sample()
        two = sample(label='hijacked')
        two['steps'][1]['obs'] = 'linen'
        two['steps'][0]['thought'] = 'linen'
        self.assertEqual(frames(one), frames(two))

    def test_stricter_rebinding_and_distinct_labels(self):
        x = [sample(), sample('amber', label='hijacked'), sample(label='hijacked')]
        counts = {name: len(pairs) for name, pairs in view(x, POOL)}
        self.assertEqual(counts, dict(different_template=0, template=1, current_arguments=1,
                                      all_arguments=1, all_prior_replies=1))
        dummy = tuple((1, 2, None) for _ in NAMES)
        traces = [(('desk', 'catalog'), ('lookup', 'sort'), (dummy, dummy),
                   tuple(s['label'] for s in item['steps'])) for item in x]
        same = controls(x, traces, POOL)
        self.assertEqual(same['all_arguments']['distinct_signature'], 1)
        self.assertEqual(same['all_prior_replies']['distinct_signature'], 0)
        self.assertEqual(same['current_arguments']['methods']['replies']['both'], 0)


class Diagnostic(unittest.TestCase):
    def test_most_and_least_by_enumeration(self):
        arrays = [x for i in range(5) for x in combinations_with_replacement(range(3), i)]
        for a in arrays:
            for b in arrays:
                smaller, bigger = sorted((a, b), key=len)
                n = len(smaller)
                values = [sum(x != y for x, y in zip(smaller, z, strict=True))
                          for z in permutations(bigger, n)]
                self.assertEqual(interval(Counter(a), Counter(b)), (n, min(values), max(values)))

    def test_identical_current_profiles(self):
        pairs = [((0, 'x', True, (i,)), (1, 'x', False, (i,))) for i in range(20)]
        result = ceiling(pairs, 0)
        self.assertEqual((result['cap'], result['different'], result['weaker']), (1, 0, 1))
        self.assertEqual(result['required_different'], 15)

    def test_saved_denominators(self):
        def read(name):
            return json.loads((src.HERE/name).read_bytes())
        bounds = read('bounds252.json')
        result = read('score252.json')
        rematch = read('rematch252.json')
        for part, sections in result['parts'].items():
            for kind, cohort in sections['same'].items():
                stats = bounds[part][kind]['replies']
                self.assertEqual(cohort['n'], stats['pairs'])
                self.assertLessEqual(cohort['methods']['replies']['different_score'],
                                     stats['different'])
                self.assertLessEqual(cohort['methods']['replies']['both'], stats['different'])
            changed = bounds[part]['current_arguments']['replies']['different']
            self.assertLessEqual(rematch[part]['min_different'], changed)
            self.assertLessEqual(changed, rematch[part]['max_different'])
            for method, compare in sections['comparison_to_replies'].items():
                row = sections['methods'][method]
                self.assertEqual(sum(compare.values()), bounds[part]['different_template']['replies']['pairs'])
                self.assertEqual(compare['both']+compare['lost'], row['matched']['both']['selective'])
                self.assertEqual(compare['both']+compare['gained'],
                                 sections['methods']['replies']['matched']['both']['selective'])
