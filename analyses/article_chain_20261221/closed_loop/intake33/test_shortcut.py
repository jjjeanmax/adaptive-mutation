"""Regression checks for the retrospective design diagnostic."""
from collections import Counter
from copy import deepcopy
from itertools import product
import json
import unittest

from audit import BASE, INDEX, MODES, FAULTS, PHASES
from shortcut import analyze, guess, predictions


class ShortcutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (BASE/'observed'/'issued.jsonl').open('rb') as f:
            cls.logs = json.loads(next(f))

    def test_both_pinned_archives(self):
        for node in INDEX:
            with self.subTest(node=node):
                out = analyze(node)
                self.assertEqual(out['n'], 2880)
                self.assertEqual(out['roles'], Counter({q: 480 for q in PHASES}))
                self.assertEqual(out['singles'], Counter({q: 320 for q in PHASES[1:]}))
                self.assertEqual(out['flags'], Counter({('observed', True): 1600,
                                                       ('flip_second', True): 320,
                                                       ('flip_second', False): 320}))
                self.assertEqual(out['by_mode'], Counter({k: 200 for k in product(FAULTS, MODES)}))
                self.assertEqual(out['both'][False, False, True], 80)
                self.assertEqual(out['both'][False, False, False], 0)
                self.assertEqual((out['cells'], out['mixed'], out['upper']), (25,25,2400))
                expected = {} if node == 'observed' else {
                    (1,'applied',True):3, (1,'written',True):3,
                    (2,'tick',True):2, (2,'issued',True):4, (2,'applied',True):4,
                    (2,'applied',False):1, (2,'written',True):4, (2,'written',False):3}
                self.assertEqual(out['late'], Counter(expected))

    def test_without_outcome_or_dispatcher_answers(self):
        expected = predictions(self.logs)
        bare = [{'info':deepcopy(log['info']), 'tick':log['tick']} for log in self.logs]
        for log in bare:
            for r in log['info']['rows']:
                del r['instruction']
                del r['at']
        self.assertEqual(predictions(bare), expected)

    def test_reject_future_observation(self):
        for key in ('cut', 'verified'):
            logs = deepcopy(self.logs)
            second = logs[1]
            f = second['info']
            (f if key == 'cut' else f['rows'][0])[key] = second['tick']
            with self.assertRaises(ValueError):
                predictions(logs)

    def test_reject_unmatched_pair(self):
        for key in ('sid', 'epoch', 'task'):
            logs = deepcopy(self.logs)
            f = logs[1]['info']
            if key == 'task':
                f['tasks'][0] = f['rows'][0]['task'] = 'another'
            else:
                f[key] = 'another'
            with self.assertRaises(ValueError):
                predictions(logs)

    def test_marker_direction_does_not_matter(self):
        for x,y,a,b in product(range(1,6), range(1,6), [False,True], [False,True]):
            result = guess((x,a), (y,b))
            self.assertEqual(result, guess((x,not a), (y,not b)))
            self.assertEqual(result, PHASES[y] if x != y and a == b else None)
