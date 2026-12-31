"""Short complete enumerations for bounds407, including horizon and ties."""
from itertools import product
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bounds407 import ARMS, INDICES, bounds, c


def call(at, status=200):
    return dict(received_s=at, status=status, target='local', source='http')


def pair(baseline, extension):
    v = [baseline]*len(ARMS)
    for _, j in INDICES:
        v[j] = extension
    return tuple(v), (0., 0.)


class TestIntervals(unittest.TestCase):
    def setUp(self):
        self.row = dict(events=[call(1.03), call(1.04), call(1.08), call(1.09)],
                        clients=[dict(time_s=t, actor=c.ref.ACTORS[k], status=200)
                                 for t, k in zip((1.05, 1.06, 1.10, 1.11), (0, 1, 0, 1))],
                        truth=[dict(time_s=0, state=0), dict(time_s=1, state=1)],
                        observation_end_s=2.)

    def test_exact_extrema(self):
        for chosen in product((0, 1), repeat=4):
            out = {j: pair((1, 2), (0, 2) if k else (1, 0)) for j, k in enumerate(chosen)}
            v = bounds(self.row, out)
            wrong, first, excluded = [], [], []
            for a, b in product((0, 1), repeat=2):
                roles = (a, 1-a, b, 1-b)
                wrong.append(sum(k != l for k, l in zip(roles, chosen)))
                first.append(chosen[roles.index(1)])
                excluded.append(sum(k == 0 and l == 1 for k, l in zip(roles, chosen)))
            for key, counts in [('new_wrong', wrong), ('test_first', first),
                                ('delta_first', first), ('new_routine_exclusion', excluded)]:
                self.assertEqual(v[key+'_min'], min(counts))
                self.assertEqual(v[key+'_max'], max(counts))
            self.assertEqual(v['test_right_min'], 4-max(wrong))
            self.assertEqual(v['test_right_max'], 4-min(wrong))

    def test_later_code_constrains_prior_assignment(self):
        self.row['observation_end_s'] = 1.035
        self.row['events'][1]['status'] = self.row['clients'][0]['status'] = 403
        v = bounds(self.row, {0: pair((1, 2), (0, 2))})
        self.assertEqual(v['test_first_min'], 1)
        self.assertEqual(v['test_first_max'], 1)
        self.assertEqual(v['test_wrong_max'], 0)

    def test_deadline_is_open(self):
        self.row['truth'][1]['time_s'] = .78
        out = {j: pair((1, 2), (0, 2)) for j in range(4)}
        self.assertEqual(bounds(self.row, out)['delta_first_max'], 0)


if __name__ == '__main__':
    unittest.main()
