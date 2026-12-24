from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score_use124 as s
from test_verify_use124 import examples


class ClockChecks(unittest.TestCase):
    def test_deadlines(self):
        for decision, end, expected in ((4, 5, True), (5, 5, False),
                                        (s.DUE-1, s.DUE, True), (s.DUE, s.DUE+1, False)):
            self.assertEqual(s.timely({'t':[0,1,2,decision,end]}), expected)

    def test_gates(self):
        good = {'t':[0,1,2,3,4], 'q':3, 'phases':[3]}
        miss = dict(good, phases=[0,3])
        bad = dict(good, phases=[0])
        self.assertTrue(s.score([good]*16+[miss]*3+[bad], 'phases')['passed'])
        self.assertFalse(s.score([good]*16+[miss]*2+[bad]*2, 'phases')['passed'])
        self.assertFalse(s.score([good]*15+[miss]*5, 'phases')['passed'])

    def test_grid(self):
        report = s.report(list(examples()))
        self.assertEqual(report['calls']['counts']['correct'], 4752)
        self.assertEqual(report['calls']['union']['correct'], 3456)
        self.assertEqual(report['calls']['counts']['timely'], 0)
        self.assertEqual(report['ceiling_counts']['max_correct'], 6480)
        self.assertEqual(report['ceiling_union']['max_correct'], 5184)
        self.assertEqual(report['changes']['total'], 2592)
