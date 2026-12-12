import unittest

from .compare_context import compare
from . import test_evaluate


class CompareContextTests(unittest.TestCase):
    def test_scoped_paired_control_and_blinded_reference(self):
        helper = test_evaluate.PhaseEvaluationTests()
        helper.setUp()
        rows = [{**helper.row(10,11,['q1']), 'context_only_phases':['q1','q2']},
                {**helper.row(20,21,['q2']), 'context_only_phases':['q1','q2']}]
        result = compare(helper.roster, rows, helper.truth)
        self.assertEqual(result['all_known_ticks'],5)
        self.assertEqual(result['paired_correct_singleton'],
                         dict(both=0, only_context=0, only_context_and_work=1, neither=4))
        self.assertEqual(result['truth_excluded_by_work'],1)
        ref = result['known_phase_reference']['by_context']['all']
        self.assertEqual((ref['known_singleton_correct'], ref['unknown_issue_ticks']), (5,5))
        self.assertIsNone(ref['issuance_coverage'])
        self.assertIsNone(compare(helper.roster,rows,[])['truth_exclusion_fraction_from_adding_work'])
        with self.assertRaises(ValueError):
            compare(helper.roster,[{**rows[0], 'context_only_phases':['q2']}],helper.truth)
