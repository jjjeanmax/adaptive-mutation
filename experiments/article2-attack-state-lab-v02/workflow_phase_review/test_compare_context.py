import unittest

from .compare_context import compare
from . import test_evaluate


class CompareContextTests(unittest.TestCase):
    def test_separate_issue_stamps_score_original_tick_and_episode_for_each_arm(self):
        helper = test_evaluate.PhaseEvaluationTests()
        helper.setUp()
        row = {**helper.row(10,21,['q1']), 'context_only_phases':['q1'],
               'branch_issued_ns':{'context':11,'combined':21}}
        result = compare(helper.roster,[row],helper.truth)
        for field, stamp, late in [('context_only',11,0), ('context_and_work',21,1)]:
            branch = result[field]
            self.assertEqual(branch['by_context']['all']['late_issue_ticks'], late)
            episode = branch['phase_episodes']['records'][0]
            self.assertEqual((episode['original_tick_ns'], episode['first_correct_singleton_issued_ns'],
                              episode['issue_delay_from_onset_ns']), (10,stamp,stamp-7))
        with self.assertRaisesRegex(ValueError,'per-arm'):
            compare(helper.roster,[row],helper.truth,layout='paired_envelope')

    def test_separate_unstamped_context_keeps_content_without_claiming_an_issue(self):
        helper = test_evaluate.PhaseEvaluationTests()
        helper.setUp()
        first = {**helper.row(10,21,['q1']), 'context_only_phases':['q1'],
                 'branch_issued_ns':{'context':None,'combined':21}}
        second = {**helper.row(20,25,['q1']), 'context_only_phases':['q1']}
        for records, layout in [([first,second], None), ([second], 'separate')]:
            result = compare(helper.roster,records,helper.truth,layout=layout)
            counts = result['context_only']['by_context']['all']
            self.assertEqual((counts['recorded_ticks'], counts['known_singleton_correct'],
                              counts['unknown_issue_ticks'], counts['issued_ticks']),
                             (len(records),len(records),len(records),0))
            self.assertIsNone(result['context_only']['phase_episodes']['records'][0]['issue_delay_from_onset_ns'])
            self.assertEqual(result['context_and_work']['by_context']['all']['issued_ticks'], len(records))
        both = compare(helper.roster,[second],helper.truth,layout='paired_envelope')
        self.assertEqual([both[arm]['phase_episodes']['records'][0]['first_correct_singleton_issued_ns']
                          for arm in ('context_only','context_and_work')], [25,25])
        for bad in (True,9,10.5):
            with self.assertRaisesRegex(ValueError,'per-arm'):
                compare(helper.roster,[{**first,'branch_issued_ns':{'context':bad,'combined':21}}],helper.truth)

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
