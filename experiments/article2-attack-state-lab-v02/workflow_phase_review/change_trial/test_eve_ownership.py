"""Observed owner bindings and adversarial integrity changes in memory only."""
import unittest
from . import eve_ownership_score as first, eve_rebind_score as second


class BindingTrialTests(unittest.TestCase):
    def test_conflict_and_exchange_are_not_equivalent(self):
        r = first.score(*first.load())['by_mode']
        self.assertEqual(r['duplicate']['outcomes']['registry']['withheld_correct'],32)
        self.assertEqual(r['swap']['outcomes']['registry']['accepted_incorrect'],64)
        self.assertEqual(r['swap']['outcomes']['direct']['accepted_incorrect'],0)
        self.assertEqual(r['missing']['outcomes']['direct']['withheld_correct'],64)
        self.assertEqual(r['healthy']['outcomes']['direct']['accepted_correct'],64)

    def test_retry_uses_the_second_service_state(self):
        r = second.score(*second.load())['counts']
        self.assertEqual(r['all']['carry_running'],48)
        self.assertEqual(r['all']['repeat_running'],144)
        self.assertEqual(r['duplicate']['repeat_running'],24)
        for group in ('early','duplicate_end'):
            self.assertEqual(r[group]['ended'],24)
            self.assertEqual(r[group]['repeat_ended'],0)
        self.assertEqual(r['all']['repeat_foreign'],0)
        for group in ('both_missing','neighbor'):
            self.assertEqual(r[group]['repeat_running'],0)

    def test_reject_modified_call_and_false_result(self):
        calls,clock,journal,rows = first.load()
        calls[0]['reply']['operation'] = calls[1]['reply']['operation']
        with self.assertRaises(ValueError):
            first.score(calls,clock,journal,rows)
        calls,clock,journal,repeats,rows = second.load()
        repeats[0]['result']['status'] = 'altered'
        with self.assertRaisesRegex(ValueError,'unreproducible'):
            second.score(calls,clock,journal,repeats,rows)

    def test_reject_moved_clocks_and_truncated_receipts(self):
        calls,clock,journal,repeats,rows = second.load()
        with self.assertRaisesRegex(ValueError,'incomplete'):
            second.score(calls,clock,journal,repeats[:-1],rows)
        clock['times'][4] = 0
        with self.assertRaisesRegex(ValueError,'clock'):
            second.score(calls,clock,journal,repeats,rows)

    def test_service_cannot_reassign_completed_operation_even_with_matching_copy(self):
        calls,clock,journal,repeats,rows = second.load()
        i = next(i for i,row in enumerate(journal) if row['op']=='inspect' and row['parts']==3)
        journal[i]['parts']=calls[i]['reply']['parts']=0
        with self.assertRaisesRegex(ValueError,'wrong response'):
            second.score(calls,clock,journal,repeats,rows)
