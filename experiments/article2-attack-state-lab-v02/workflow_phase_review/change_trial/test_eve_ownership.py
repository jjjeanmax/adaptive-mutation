"""Observed owner bindings and adversarial integrity changes in memory only."""
import unittest
from . import eve_ownership_score as first, eve_rebind_score as second
from . import eve_use_boundary_score as boundary, eve_serial_peer as service


class BindingTrialTests(unittest.TestCase):
    def test_intervening_completion_requires_service_check(self):
        counts = boundary.score(*boundary.load())['counts']
        self.assertEqual(counts['all']['initial_ended'],192)
        self.assertEqual(counts['before']['repeat_ended'],0)
        self.assertEqual(counts['after']['repeat_ended'],96)
        self.assertEqual(counts['all']['boundary_running'],192)
        self.assertEqual(counts['all']['boundary_ended'],0)
        self.assertEqual(counts['all']['missing_initial'],0)

    def test_service_rejects_mismatched_and_already_completed_task(self):
        state = dict(parts=2,resource='file',operation='abc',version=2)
        req = dict(expected_version=2,expected_resource='file',expected_token='abc',eligible=True)
        self.assertTrue(service.admit(req,state))
        self.assertFalse(service.admit(req,dict(state,parts=3)))
        for field,value in [('expected_version',1),('expected_resource','directory'),
                            ('expected_token','def'),('eligible',False)]:
            self.assertFalse(service.admit(dict(req,**{field:value}),state))

    def test_forged_receipt_and_tampered_prior_snapshot_are_detected(self):
        calls,clock,journal,repeats,rows = boundary.load()
        i = next(i for i,row in enumerate(journal) if row['op']=='use' and row['parts']==3)
        journal[i]['admitted']=calls[i]['reply']['admitted']=True
        with self.assertRaisesRegex(ValueError,'wrong response'):
            boundary.score(calls,clock,journal,repeats,rows)
        journal[i]['admitted']=calls[i]['reply']['admitted']=False
        rows[0]['results']['direct']['owner_phase']=None
        with self.assertRaisesRegex(ValueError,'unreproducible'):
            boundary.score(calls,clock,journal,repeats,rows)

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
