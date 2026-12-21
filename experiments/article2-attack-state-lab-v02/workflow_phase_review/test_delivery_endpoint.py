import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from .delivery_endpoint import measure, score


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
