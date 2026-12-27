import json
import unittest

import support246 as calc
from phase_request_training_support import TrainingSupport, GAP, signature


class SupportTest(unittest.TestCase):
    def test_only_exact_signature_retains_original_set(self):
        past = ((1,1,3),)
        seen = signature(past,"GET",0,2)
        rule = TrainingSupport([seen])
        self.assertEqual(rule.answer(25,past,1,2,"GET",0,2),25)
        self.assertEqual(rule.answer(8,past,1,2,"GET",0,1),63)
        self.assertEqual(rule.answer(1,past,1,1,"GET",0,2),63)
        self.assertEqual(rule.answer(1,past,1,1+GAP,"GET",0,2),1)
        self.assertEqual(rule.answer(1,past,1,2+GAP,"GET",0,2),63)
        self.assertEqual(rule.answer(False,past,1,2,"GET",0,2),63)

    def test_repeated_control_and_archive(self):
        data = json.loads(calc.OUT.read_bytes())
        self.assertEqual(data["seal"],calc.s.LOCK)
        self.assertEqual(data["vectors"],30705)
        self.assertEqual(data["numeric"],calc.control(TrainingSupport([])))
        self.assertEqual(data["numeric"]["counts"]["unknown"],600)
        for group,counts in data["r08b"].items():
            self.assertEqual(counts["base"],dict(clean=5609,both_bursts=5465)[group])
            self.assertLess(counts["guard"],counts["base"])
            self.assertLessEqual(counts["new_errors"],counts["old_errors"])
            self.assertEqual(counts["base"]-counts["guard"],
                             sum(counts.get(f"lost_q{i}",0) for i in range(6)))
