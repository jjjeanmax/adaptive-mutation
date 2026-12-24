from collections import defaultdict
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import loss124 as trial
from test_verify_use124 import examples
from phase_invocation import ALL, DUE_NS


class MissingProjection(unittest.TestCase):
    def test_all_equivalent_rows(self):
        compatible = defaultdict(set)
        for row in examples():
            for counts in [tuple(row['reads']), *trial.remove_one(row)]:
                compatible[row['w'], row['r'], counts].add(row['q'])
        key = trial.Invocation('s', 'a', 1, 'c')
        for (w, r, counts), roles in compatible.items():
            obs = trial.Observation(key, counts, 0, True)
            self.assertEqual(trial.with_one_loss(key, w, r, obs, 0), tuple(sorted(roles)))

    def test_missing_binding(self):
        key = trial.Invocation('s', 'a', 1, 'c')
        obs = trial.Observation(key, (0,)*15 + (1,), 10, True)
        self.assertEqual(trial.with_one_loss(key, 1, 1, obs, 15), (0, 3, 5))
        for bad in (None, obs._replace(complete=False), obs._replace(key=key._replace(task='b')),
                    obs._replace(reads=(0,)*17), obs._replace(reads=(1,)*14+(2,2))):
            self.assertEqual(trial.with_one_loss(key, 1, 1, bad, 15), ALL)
        full = obs._replace(reads=(1,)*15+(2,))
        self.assertEqual(trial.with_one_loss(key, 1, 1, full, 15), (5,))
        self.assertEqual(trial.with_one_loss(key, 1, 1, obs, 10+DUE_NS), ALL)

    def test_cached_no_extra_counter(self):
        row = dict(w=16, r=1, shared=1, q=3, reads=[1]*16)
        self.assertEqual(list(trial.remove_one(row)), [(0,)*16])
        row.update(shared=0, reads=[2]*4+[1]*12)
        self.assertEqual(set(trial.remove_one(row)), {(1,)*16, (1,)*4+(0,)*12})
