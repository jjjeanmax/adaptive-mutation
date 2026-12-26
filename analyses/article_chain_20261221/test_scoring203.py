import unittest
from copy import deepcopy

from score203 import read, score, timings, HERE, SEAL, digest, LIMIT


class Score203(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = read('live203')

    def test_durable(self):
        self.assertEqual(digest(HERE/'live203.json'),SEAL)
        self.assertEqual(score(self.raw),read('score203'))

    def test_grain_and_latency_boundaries(self):
        obs = [1,2,3,4,5,6,7,8,9]
        self.assertEqual(timings(obs,obs,True)['strict'],1)
        self.assertEqual(timings(obs,obs,False)['strict'],0)
        for t in (5,8):
            variant = obs.copy()
            variant[5 if t==5 else 4] = t
            self.assertEqual(timings(variant,obs,True)['strict'],0)
        ctrl = obs.copy()
        ctrl[7] = 5
        self.assertEqual(timings(obs,ctrl,True)['strict'],0)
        late = [1,2,3,4,2+LIMIT,3+LIMIT,4+LIMIT,5+LIMIT,6+LIMIT]
        self.assertEqual(timings(late,late,True)['strict'],0)

    def test_altered_reference_or_missing_case(self):
        for fault in ('audit','row','sql','times','case'):
            changed = deepcopy(self.raw)
            cases = changed['trials'][0]['cases']
            if fault=='case':
                cases.pop()
            else:
                arm = dict(cases[0]['arms'])['observed']
                if fault=='times':
                    arm['times'][3] = 0
                else:
                    arm[fault].clear()
            with self.assertRaises((ValueError,TypeError)):
                score(changed)

    def test_wrong_prediction_cannot_change_truth(self):
        changed = deepcopy(self.raw)
        case = changed['trials'][0]['cases'][0]
        receipt = dict(case['arms'])['observed']['receipt']
        receipt[:2] = ['unknown','unknown']
        counts = score(changed)
        self.assertEqual(counts['totals']['all']['correct'],255)
        self.assertEqual(counts['pairs']['correct'],127)
        self.assertEqual(counts['value_ceiling'],128)
