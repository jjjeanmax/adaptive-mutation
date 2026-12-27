"""Regression checks for the three archived evaluations, without raw identifiers."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import score234 as a
import score234b as b
import score234c as c


class SavedEvidence(unittest.TestCase):
    def test_artifacts_match_frozen_inputs(self):
        for scorer, n in ((a, 120), (b, 384), (c, 672)):
            with self.subTest(script=scorer.__name__):
                self.assertEqual(len(scorer.load()), n)
                output = json.loads(scorer.DEST.read_bytes())
                self.assertEqual(output['script'], scorer.a.c.digest(Path(scorer.__file__)))
                self.assertIsNone(output['corporate'])

    def test_no_other_source_versions(self):
        for scorer in (b, c):
            current = scorer.h.pins()
            current['added'][scorer.MODULE] = '0'*64
            with patch.object(scorer.h, 'pins', return_value=current):
                with self.assertRaises((ValueError, AssertionError, RuntimeError)):
                    scorer.capture_pins()

    def test_uncertainty_is_not_success(self):
        unit = a.unit(1, 3, 1)
        self.assertEqual((unit['correct'], unit['excluded'], unit['repaired']), (0, 0, 1))
        self.assertEqual(a.unit(3, 1, 1)['extra'], 1)

    def test_origin_does_not_invent_authority(self):
        masks = (1, 1, 2, 2)
        self.assertEqual(b.expected(masks, 'origin', 0, 0), (1, 1))
        self.assertEqual(b.expected(masks, 'origin', 1, 0), (2, 2))
        self.assertEqual(b.expected(masks, 'origin', -1, 0), (3, 3))
        self.assertEqual(b.expected((4, 8, 0, 0), 'origin', -1, 0), (4, 8))
        self.assertEqual(b.expected(masks, 'control', 0, 0), b.UNKNOWN)

    def test_deadlines_are_strict_and_receipt_can_be_later(self):
        trial = [0]*8 + [7, 8, 10, b.GAP-1]
        control = [0]*10 + [9]
        self.assertTrue(b.timely(trial, control))
        self.assertTrue(b.delivered(trial, control))
        control[10] = 8
        self.assertTrue(b.timely(trial, control))
        self.assertFalse(b.delivered(trial, control))
        control[10] = 7
        self.assertFalse(b.timely(trial, control))
        control[10] = 11
        trial[11] = b.GAP
        self.assertFalse(b.timely(trial, control))
        self.assertFalse(b.delivered(trial, control))
        trial[11] -= 1
        trial[8] = trial[9] = trial[10]
        self.assertFalse(b.timely(trial, control))
        self.assertFalse(b.delivered(trial, control))

    def test_bounds_respect_joint_assignments(self):
        block = ((0, 1), ((1, 0), (0, 1)))
        bounds = c.joint([], [block], [1, 1], [2, 2], {0, 1})
        for prefix in ('min_', 'max_'):
            self.assertEqual(bounds[prefix+'extra_non_q1'], 1)
            self.assertEqual(bounds[prefix+'correct'], 1)
            self.assertEqual(bounds[prefix+'delta_e'], -1)
        known = c.joint([(0, 1), (1, 0)], [], [2, 1], [1, 3], set())
        self.assertEqual(known['max_n'], 0)
        self.assertEqual(known['max_extra_non_q1'], 0)

    def test_archive_limit_and_no_claim_on_latency(self):
        result = json.loads(c.DEST.read_bytes())
        self.assertIsNone(result['timely'])
        for arm, worst in (('original', 138), ('notice', 146)):
            q = result['transfer']['r04/clean/'+arm]['limits']['q1']
            n, _, excluded = q['min_retained']
            self.assertEqual((n, excluded), (2916, worst))
            self.assertEqual(q['robust'], 20*worst <= n)
