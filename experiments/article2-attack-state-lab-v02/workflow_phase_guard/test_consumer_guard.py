import unittest
from pathlib import Path
from .consumer_guard import CONSUMER_PROFILE, ConsumerGuard, audit_archived_receipts
from .estimator import LOCAL_PROFILE, VERSION


class ConsumerTest(unittest.TestCase):
    def setUp(self):
        self.b=['entity','sid','epoch','scope','clock']
        self.consumer=ConsumerGuard(self.b,'token',period_ns=15,max_age_ns=18,evidence_profile=CONSUMER_PROFILE)
        self.row={'binding':self.b,'version':VERSION,'evidence_profile':LOCAL_PROFILE,
                  'work_at_snapshot':'A','reason':'verified_task_operation','tick_ns':13,
                  'snapshot_ns':10,'work_age_ns':3,'phases':['q3'],'context_only_phases':['q3','q5']}

    def test_explicit_consumer_and_producer_profiles_and_supported_pair_required(self):
        for profile in (None, 'unrelated'):
            self.consumer = ConsumerGuard(self.b,'token',period_ns=15,max_age_ns=18,evidence_profile=profile)
            self.open()
            self.assertEqual(self.receive()['reason'], 'unsupported_consumer_profile')
        for edit in ({'phases':['q5']}, {'phases':['q0']}, {'context_only_phases':['q3']},
                     {'context_only_phases':['q0','q3','q5']}, {'phases':['q3','q5']},
                     {'evidence_profile':'another'}, {'reason':'something_else'}):
            self.setUp()
            self.open()
            self.assertEqual(len(self.receive(row={**self.row, **edit})['phases']), 6)
        self.setUp()
        self.open()
        self.assertEqual(self.receive(row={**self.row,'phases':['q5'],'work_at_snapshot':'B'})['phases'],['q5'])

    def test_producer_issue_reversal_and_singleton_masquerading_as_finish(self):
        self.open()
        self.receive(20,issued=19)
        newer = {**self.row, 'tick_ns':16, 'work_age_ns':6}
        self.assertEqual(self.receive(21,row=newer,issued=17)['reason'], 'nonmonotone_issue')
        self.setUp()
        self.open()
        self.assertEqual(self.receive(row={**self.row,'reason':'task_completed'})['reason'], 'inconsistent_completion')
        self.assertFalse(self.consumer.completed)

    def event(self,kind,seq,source,at,**kwargs):
        return self.consumer.lifecycle(kind=kind,binding=self.b,task_token='token',seq=seq,
            source_ns=source,received_ns=at,**kwargs)

    def open(self,end=100):
        self.event('open',1,5,7,interval=(0,end))

    def receive(self,at=15,row=None,issued=14,task='token'):
        return self.consumer.receive(self.row if row is None else row,task_token=task,issued_ns=issued,received_ns=at)

    def test_receipt_is_not_use_time(self):
        self.open()
        self.assertEqual(self.receive()['phases'],['q3'])
        self.event('finish',2,14,16)
        self.assertEqual(self.consumer.use(17)['reason'],'task_completed')

    def test_equal_delivery_order_finish_first_or_second(self):
        self.open()
        self.assertEqual(self.receive()['phases'],['q3'])
        self.event('finish',2,13,15)
        self.assertEqual(self.consumer.use(15)['reason'],'task_completed')

    def test_timeout_card_and_source(self):
        self.open(end=16)
        self.assertEqual(self.receive()['phases'],['q3'])
        self.assertEqual(self.consumer.use(16)['reason'],'outside_task_validity')
        self.setUp()
        self.open()
        self.receive()
        self.event('progress',2,25,25)
        self.assertEqual(self.consumer.use(29)['reason'],'stale_at_use')

    def test_expired_evidence_at_receipt(self):
        self.open()
        row={**self.row,'tick_ns':25,'work_age_ns':15}
        self.assertEqual(self.receive(30,row,26)['reason'],'stale_at_use')

    def test_missing_unknown_or_malformed(self):
        self.assertEqual(self.receive()['reason'],'lifecycle_unavailable')
        self.setUp()
        self.open()
        self.receive()
        self.consumer.lost_lifecycle(received_ns=16)
        self.assertEqual(self.consumer.use(16)['reason'],'lifecycle_unavailable')
        self.setUp()
        self.open()
        self.assertEqual(self.event('progress',3,9,10),'lifecycle_gap')
        self.assertEqual(len(self.receive()['phases']),6)

    def test_unrelated_records_do_not_confirm_task_or_finish(self):
        self.open()
        self.assertEqual(self.consumer.lifecycle(kind='finish',binding=self.b,task_token='other',
            seq=2,source_ns=10,received_ns=11),'foreign_lifecycle')
        self.assertEqual(self.receive(task='other')['reason'],'foreign_prediction')
        self.assertEqual(self.receive()['phases'],['q3'])
        row={**self.row,'binding':[ *self.b[:-1],'different clock']}
        self.assertEqual(self.receive(row=row)['reason'],'foreign_prediction')

    def test_older_point_cannot_reopen_newest_ambiguous_decision(self):
        self.open()
        self.receive()
        ambiguous={**self.row,'tick_ns':17,'phases':['q3','q5'],'reason':'target_receipt_missing'}
        self.assertEqual(self.receive(19,ambiguous,18)['reason'],'no_supported_point')
        self.assertEqual(self.receive(20)['reason'],'nonincreasing_prediction_tick')
        self.assertEqual(self.consumer.use(21)['reason'],'no_supported_point')

    def test_clock_reversal_or_missing_progress_cannot_sustain_point(self):
        self.open()
        self.receive()
        with self.assertRaises(ValueError):
            self.consumer.use(14)
        self.assertEqual(self.consumer.use(24)['reason'],'stale_lifecycle')

    def test_retrospective_bounds_separate_clocks(self):
        r=audit_archived_receipts(Path(__file__).parent)
        self.assertEqual(r['known_singleton_ticks'],240)
        self.assertEqual(len(r['late_receipts']),5)
        self.assertTrue(all(x['age_within_limit'] and x['source_card_still_valid'] for x in r['late_receipts']))
        self.assertFalse(any(x['prior_output_at_consumer_already_confirmed_completion'] for x in r['late_receipts']))
        self.assertEqual(r['preventable_via_direct_source_if_delivered_before_use_bounds'],[0,5])
        self.assertEqual(r['preventable_via_observer_relay_if_delivered_before_use_bounds'],[0,4])
        self.assertIsNone(r['actual_prevented_by_new_guard'])
