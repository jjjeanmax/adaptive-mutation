import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from .delivery_endpoint import measure, score
from .task_receiver import decision_digest
from .task_stream import WORK_VERSION


class DeliveryEndpointTests(unittest.TestCase):
    def setUp(self):
        self.key = ['entity','sid','epoch','scope','clock@host']
        self.roster = [dict(binding=self.key,origin_ns=0,period_ns=10,tick_count=5,end_ns=60)]
        self.policy = dict(profile='Lab02-phase-delivery-policy/1',deadline_ns=5,
                           max_exclusion_risk=[1,5],layout='paired_envelope',receiver_source_id='consumer',
                           groups=[dict(binding=self.key,group_id='campaign')])
        self.truth = {'online_source_ids':['queue'], 'online_evidence':{}, 'intervals':[], 'evidence':{}}
        for i,start,end,phase in ((1,1,25,'q3'),(2,25,48,'q5')):
            ref = str(i)
            self.truth['intervals'].append(dict(binding=self.key,start_ns=start,end_ns=end,phase=phase,
                context='unknown',context_evidence_id=None,phase_evidence_id=ref))
            self.truth['evidence'][ref] = dict(binding=self.key,start_ns=start,end_ns=end,
                source_id='external',authority='reviewer',kind='phase_review',value=phase,sha256='b'*64)
        self.receiver = dict(profile='Lab02-phase-receiver/1',source_id='consumer',receipts=[])

    def row(self,t,combined,context=None,issued=None):
        return dict(binding=self.key,tick_ns=t,issued_ns=t+1 if issued is None else issued,
                    phases=combined,context_only_phases=context if context is not None else combined,evidence_ids=[])

    def receipt(self,row,when,arm=None):
        phases={'context':row['context_only_phases'],'combined':row['phases']}
        return dict(binding=self.key,tick_ns=row['tick_ns'],receiver_clock_domain=self.key[-1],
            received_ns=when,observed_phase_sets=phases if arm is None else {arm:phases[arm]})

    def run_score(self,rows,receipts=()):
        receiver = {**self.receiver,'receipts':list(receipts)}
        return measure(self.roster,rows,self.truth,self.policy,receiver)

    def task_score(self, intervals, rows, arrivals, *, strict=False):
        def scoped(row):
            return dict(row, task_id='task')
        policy = dict(self.policy, profile='Lab02-phase-delivery-policy/2', deadline_ns=15,
                      groups=list(map(scoped, self.policy['groups'])))
        truth = dict(self.truth, evidence={}, intervals=[])
        for i, (start, end, phase) in enumerate(intervals):
            ref = str(i) if phase else None
            interval = dict(binding=self.key, task_id='task', start_ns=start, end_ns=end)
            truth['intervals'].append(dict(interval, context='unknown', phase=phase, phase_evidence_id=ref))
            if phase:
                truth['evidence'][ref] = dict(interval, kind='phase_review', source_id='external',
                                              authority='reviewer', value=phase, sha256='b'*64)
        predictions = [dict({'task_applicability': 'unverified', 'valid_until_ns': 100}, **scoped(r))
                       for r in rows]
        received = []
        for r, t in zip(predictions, arrivals):
            if t is not None:
                receipt = scoped(self.receipt(r, t))
                if strict:
                    receipt['decision_sha256'] = decision_digest(r)
                received.append(receipt)
        receiver = dict(self.receiver, profile='Lab02-phase-receiver/2', receipts=received)
        return measure(list(map(scoped, self.roster)), predictions, truth, policy, receiver,
                       task_bound=True, strict_stream=strict)

    def test_strict_pairs_use_current_outcomes_at_next_tick_and_preserve_legacy_delta(self):
        intervals = [(0, 30, 'q3')]
        rows = [self.row(t, ['q3'], ['q0', 'q3']) for t in (10, 20)]
        # The first delivery meets its service deadline but coincides with the next tick.
        strict = self.task_score(intervals, rows, [20, 21], strict=True)
        for report in (strict['all'], strict['per_phase']['q3'], strict['per_group']['campaign']):
            self.assertEqual(report['timely_pairs']['combined_only'], 2)
            self.assertEqual(report['combined_minus_context_fraction_bounds'], [1, 1])
            self.assertEqual(report['current_pairs'],
                             dict(combined_only=1, context_only=0, both=0, neither=1, unresolved=0))
            self.assertEqual(report['current_combined_minus_context_count_bounds'], [1, 1])
            self.assertEqual(report['current_combined_minus_context_fraction_bounds'], [.5, .5])
        empty = strict['per_phase']['q1']
        self.assertEqual(empty['current_combined_minus_context_fraction_bounds'], [None, None])
        legacy = self.task_score(intervals, rows, [20, 21])['all']
        self.assertNotIn('current_pairs', legacy)
        self.assertNotIn('current_combined_minus_context_fraction_bounds', legacy)
        self.assertEqual(legacy['combined_minus_context_fraction_bounds'], [1, 1])

    def test_current_delta_bounds_keep_paired_uncertainty_and_missing_predictions(self):
        rows = [self.row(10, ['q3']), self.row(20, ['q3'], ['q0', 'q3']),
                self.row(30, ['q3'], ['q0', 'q3'], issued=40)]
        # Unknown shared receipt on identical answers contributes zero difference.
        # The second contributes [0,1], the expired third [0,0], the missing fourth [-1,1].
        result = self.task_score([(0, 50, 'q3')], rows, [None]*3, strict=True)['all']
        self.assertEqual(result['current_pairs'],
                         dict(combined_only=0, context_only=0, both=0, neither=1, unresolved=3))
        self.assertEqual(result['current_combined_minus_context_count_bounds'], [-1, 2])
        self.assertEqual(result['current_combined_minus_context_fraction_bounds'], [-.25, .5])
        self.assertEqual(result['combined_minus_context_fraction_bounds'], [-.25, .75])

    def test_annotation_splits_keep_real_deadline_and_application_expires_on_next_tick(self):
        rows = [self.row(t, ['q0']) for t in (10, 20)]
        for arrival in (11, 19, 20, 21):
            with self.subTest(arrival=arrival):
                whole = self.task_score([(0, 30, 'q0')], rows, [arrival, 21])
                split = self.task_score([(0, 11, 'q0'), (11, 30, 'q0')], rows, [arrival, 21])
                self.assertEqual(whole, split)
                self.assertEqual(whole['all']['combined']['timely_correct_count_bounds'], [2, 2])
                counts = whole['task_changes']['all']
                self.assertEqual(counts['changes'], 0)
                self.assertEqual(counts['combined']['current_correct'], 1 + (arrival < 20))
                self.assertEqual(counts['combined']['timely_but_not_current'], int(arrival >= 20))

    def test_transition_requires_two_correct_receipts_and_records_delay_from_boundary(self):
        rows = [self.row(10, ['q3']), self.row(20, ['q3']), self.row(30, ['q5'], ['q3','q5']),
                self.row(40, ['q5']), self.row(50, ['q3'])]
        intervals = [(0, 25, 'q3'), (25, 45, 'q5'), (45, 59, 'q3')]
        result = self.task_score(intervals, rows, [12, 25, 34, 41, None])
        report = result['task_changes']
        self.assertEqual(report['all'], report['per_group']['campaign'])
        self.assertEqual(report['all']['changes'], 2)
        self.assertEqual(report['all']['both_have_ticks'], 2)
        self.assertEqual(report['all']['combined']['both_current'], 1)
        self.assertEqual(report['all']['combined']['first_observed_new_delays_ns'], [9])
        self.assertEqual(report['all']['context']['first_observed_new_delays_ns'], [16])
        self.assertEqual(report['per_change']['q5->q3']['combined']['no_new_current'], 1)
        self.assertEqual(report['per_phase']['q3']['combined']['missing_receipt'], 1)
        self.assertEqual(report['per_phase']['q3']['combined']['received_after_state_end'], 1)
        self.assertEqual(report['per_phase']['q5']['context']['ambiguous'], 1)

    def test_unknown_gaps_and_phases_without_ticks_do_not_create_shortcuts(self):
        rows = [self.row(10, ['q3']), self.row(20, ['q5'])]
        for gap, count in (([], 0), ([(13, 16, None)], 0), ([(13, 16, 'q4')], 2)):
            result = self.task_score([(0, 13, 'q3'), *gap, (16, 29, 'q5')], rows, [12, 21])
            report = result['task_changes']
            self.assertEqual(report['all']['changes'], count)
            self.assertEqual(report['all']['states_without_tick'], int(count > 0))
            self.assertNotIn('q3->q5', report['per_change'])
            self.assertEqual(report['all']['combined']['both_current'], 0)

    def test_expired_invalid_and_missing_are_never_counted_as_current(self):
        rows = [dict(self.row(10, ['q3']), valid_until_ns=12),
                dict(self.row(20, ['q3']), input_error='invalid_work_observation'),
                self.row(30, ['q3']), self.row(40, ['q5'])]
        report = self.task_score([(1, 60, 'q3')], rows, [12, 21, None, 42])['task_changes']['all']
        self.assertEqual(report['combined']['current_correct'], 0)
        self.assertEqual(report['combined']['wrong_singleton'], 1)
        self.assertEqual(report['combined']['missing_receipt'], 1)
        self.assertEqual(report['combined']['missing_prediction'], 1)

    def test_stream_support_is_required_for_current_credit_in_both_arms(self):
        ref = dict(binding=self.key, task_id='task', source_id='queue', available_ns=1,
                   sha256='1'*64, observation_sha256='2'*64)
        self.truth['online_evidence'] = {'ctx': ref}
        row = dict(self.row(10, ['q0']), type='decision', observer_profile=WORK_VERSION,
                   reason='independently_authorized_exclusive_task', work_evidence_used=False,
                   evidence_ids=['ctx'], context_only_evidence_ids=['ctx'])
        for change in ({}, dict(reason='other'), dict(evidence_ids=[]), dict(context_only_evidence_ids=[]),
                       dict(observer_profile='unsupported'), dict(work_evidence_used=True)):
            with self.subTest(change=change):
                result = self.task_score([(1, 15, 'q0')], [dict(row, **change)], [11])
                for arm in ('context', 'combined'):
                    self.assertEqual(result['all'][arm]['timely_correct_count_bounds'], [1, 1])
                    counts = result['task_changes']['all'][arm]
                    self.assertEqual(counts['current_correct'], int(not change))
                    self.assertEqual(counts['timely_but_not_current'], int(bool(change)))

    def test_optional_receipt_digest_covers_more_than_phase_sets(self):
        row = self.row(10, ['q3'])
        receipt = dict(self.receipt(row, 12), decision_sha256=decision_digest(row))
        self.assertEqual(self.run_score([row], [receipt])['all']['combined']['receipts_known'], 1)
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.run_score([dict(row, issued_ns=12)], [receipt])

    def test_evidence_expiry_is_exclusive_even_before_the_service_deadline(self):
        row = dict(self.row(10, ['q3']), valid_until_ns=13)
        for arrival, success in ((12, 1), (13, 0), (14, 0)):
            with self.subTest(arrival=arrival):
                result = self.run_score([row], [self.receipt(row, arrival)])
                for arm in ('context', 'combined'):
                    counts = result['all'][arm]
                    self.assertEqual(counts['timely_correct_count_bounds'][0], success)
                    self.assertEqual(counts['correct_singletons_ignoring_delivery'], 1)

    def test_deadline_inclusive_episode_end_exclusive_known_denominator(self):
        rows = [self.row(10,['q3'],['q1','q3']),self.row(20,['q3']),self.row(30,['q3'],['q3','q5']),
                self.row(40,['q5']),self.row(50,['q0'])]
        out = self.run_score(rows,[self.receipt(r,t) for r,t in zip(rows,[15,25,32,46,51])])
        m = out['all']
        self.assertEqual((m['known_phase_ticks'],m['unknown_phase_ticks']), (4,1))
        self.assertEqual(m['combined']['timely_correct_count_bounds'],[1,1])
        self.assertEqual(m['combined']['truth_exclusion_fraction_bounds'],[.25,.25])
        self.assertEqual(m['combined']['empirical_exclusion_budget'],'exceeds')
        self.assertEqual(m['context']['empirical_exclusion_budget'],'within')
        self.assertEqual(m['timely_pairs'],dict(combined_only=1,context_only=0,neither=3,both=0,unresolved=0))
        self.assertEqual(out['per_group']['campaign'],m)
        self.assertEqual(out['per_phase']['q5']['known_phase_ticks'],2)
        self.assertIsNone(out['per_phase']['q4']['combined']['timely_correct_fraction'])

    def test_receiver_unknown_exposure_bounds_and_same_envelope(self):
        rows = [self.row(10,['q3']),self.row(20,['q3'],issued=25),self.row(30,[])]
        out = measure(self.roster,rows,self.truth,self.policy)['all']
        # No delivery witness, but row 20 was issued at the phase end; one decision (40) is missing.
        self.assertEqual(out['combined']['timely_correct_count_bounds'],[0,2])
        self.assertIsNone(out['combined']['timely_correct_fraction'])
        self.assertEqual(out['combined']['truth_exclusion_count_bounds'],[1,2])
        self.assertEqual(out['combined_minus_context_fraction_bounds'],[-.25,.25])
        self.assertEqual(out['timely_pairs']['unresolved'],2)

    def test_receipts_for_branches_need_distinct_arrivals(self):
        self.policy['layout']='separate'
        rows = [self.row(t,[p]) for t,p in [(10,'q3'),(20,'q3'),(30,'q5'),(40,'q5')]]
        first = rows[0]
        first['branch_issued_ns']={'context':11,'combined':11}
        out = self.run_score(rows,[self.receipt(first,13,'context'),self.receipt(first,19,'combined')])['all']
        self.assertEqual(out['timely_pairs']['context_only'],1)
        self.assertEqual(out['context']['timely_correct_count_bounds'],[1,4])
        self.assertEqual(out['combined']['timely_correct_count_bounds'],[0,3])
        with self.assertRaisesRegex(ValueError,'envelope'):
            self.run_score(rows,[self.receipt(first,13)])

    def test_retrospective_run_timestamp_cannot_prove_late_historical_delivery(self):
        rows = [self.row(t,[p],issued=t+100) for t,p in [(10,'q3'),(20,'q3'),(30,'q5'),(40,'q5')]]
        out = measure(self.roster,rows,self.truth,self.policy,timing_mode='retrospective')['all']
        self.assertEqual(out['combined']['timely_correct_count_bounds'],[0,4])
        self.assertEqual(out['combined_minus_context_fraction_bounds'],[0,0])

    def test_receipt_identity_integrity_and_clock(self):
        row = self.row(10,['q3'])
        receipt = self.receipt(row,12)
        for key,value in [('binding',['e','other','epoch','s','clock@host']),('tick_ns',20),
                          ('observed_phase_sets',{'context':['q0'],'combined':['q3']}),
                          ('receiver_clock_domain','other'),('received_ns',10),('received_ns',True)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.run_score([row],[{**receipt,key:value}])
        with self.assertRaisesRegex(ValueError,'duplicate'):
            self.run_score([row],[receipt,receipt])
        with self.assertRaisesRegex(ValueError,'live receipt'):
            measure(self.roster,[row],self.truth,self.policy,self.receiver,'retrospective')
        for issuer in ('queue','external'):
            with self.subTest(issuer=issuer), self.assertRaisesRegex(ValueError,'source'):
                measure(self.roster,[row],self.truth,{**self.policy,'receiver_source_id':issuer},
                        {**self.receiver,'source_id':issuer})

    def test_archive_primary_receipt_and_prediction_commitment(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp)
            def put(name,data):
                raw=json.dumps(data).encode()
                (folder/name).write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()
            refs={}
            for ref,item in self.truth['evidence'].items():
                doc={'profile':'Lab02-independent-attestation/1','authority':item['authority'],
                     'source_id':item['source_id'],'assertions':{ref:{k:item[k] for k in ('binding','start_ns','end_ns','value','kind')}}}
                name='phase-'+ref+'.json'
                refs[ref]={'file':name,'sha256':put(name,doc)}
            row=self.row(10,['q3'],['q1','q3'])
            files={'roster.json':put('roster.json',self.roster),'predictions.jsonl':put('predictions.jsonl',row),
                   'truth.json':put('truth.json',{**self.truth,'evidence':refs})}
            head=put('manifest.json',dict(profile='Lab02-phase-review/2',files_sha256=files))
            prespecified=put('delivery_policy.json',{**self.policy,'roster_sha256':files['roster.json']})
            evidence=put('receiver.json',{**self.receiver,'receipts':[self.receipt(row,14)]})
            m=score(folder,head,prespecified,evidence,files['predictions.jsonl'])
            self.assertTrue(m['prediction_pin_supplied'])
            self.assertEqual(m['all']['combined']['timely_correct_count_bounds'],[1,4])
            with self.assertRaisesRegex(ValueError,'pre-adjudication'):
                score(folder,head,prespecified,evidence,'a'*64)
            put('receiver.json',{**self.receiver,'receipts':[self.receipt(row,20)]})
            with self.assertRaisesRegex(ValueError,'digest'):
                score(folder,head,prespecified,evidence)


if __name__ == '__main__':
    unittest.main()
