import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from .evaluate import evaluate, score_archive


class PhaseEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.bind = ['user','sid','epoch','scope','monotonic@boot']
        self.roster = [{'binding':self.bind,'origin_ns':0,'tick_count':5,'period_ns':10,'end_ns':60}]
        self.truth = {
            'online_source_ids':['queue','runtime_context'],
            'online_evidence':{k:{'source_id':k,'sha256':'f'*64} for k in ('queue','runtime_context')},
            'evidence':{
                'incident':{'kind':'context_review','value':'incident','source_id':'external_case','authority':'analyst A','sha256':'a'*64},
                'benign':{'kind':'context_review','value':'benign','source_id':'external_case','authority':'analyst A','sha256':'e'*64},
                **{f'phase_{p}':{'kind':'phase_review','value':p,'source_id':'timeline','authority':'analyst B','sha256':'b'*64}
                   for p in ('q0','q1','q2','q3')}},
            'intervals':[self.interval(7,28,'q1',True),self.interval(28,48,'q2'),self.interval(48,58,'q3')]}
        for r in self.truth['evidence'].values():
            r.update(binding=self.bind,start_ns=0,end_ns=60)

    def interval(self, start, end, phase, confirmed=False):
        return {'binding':self.bind,'start_ns':start,'end_ns':end,'context':'incident','phase':phase,
                'context_evidence_id':'incident','phase_evidence_id':'phase_'+phase,'onset_confirmed':confirmed}

    def row(self,t,issued,phases,telemetry='observed'):
        return {'binding':self.bind,'tick_ns':t,'issued_ns':issued,'phases':phases,'telemetry':telemetry,
                'evidence_ids':['queue','runtime_context']}

    def test_denominators_include_missing_rows_abstention_ambiguity_and_late_detections(self):
        rows = [self.row(10,11,['q0','q1']),self.row(20,21,[],'unavailable'),
                self.row(30,52,['q2']),self.row(50,51,['q3'])]
        result = evaluate(self.roster,rows,self.truth)
        m = result['by_context']['incident']
        self.assertEqual((m['missing'],m['empty_set'],m['ambiguous'],m['late_issue_ticks']),(1,1,1,1))
        self.assertEqual(m['set_contains_truth_all_known'],3/5)
        self.assertEqual(m['singleton_accuracy_all_known'],2/5)
        self.assertEqual(m['singleton_accuracy_among_known_singletons'],1)
        self.assertEqual(m['unavailable'],1)
        self.assertEqual(result['matrix_known_truth']['q2']['missing'],1)
        eps = result['phase_episodes']
        self.assertEqual((eps['labeled'],eps['undetected'],eps['first_correct_issued_after_or_at_end']),(3,1,1))
        self.assertEqual(eps['median_issue_delay_ns_conditional_on_known_detected_onset'],13.5)

    def test_equal_observations_can_have_different_independently_reviewed_context(self):
        benign = ['user','other_sid','epoch','scope','monotonic@boot']
        enrollment = [*self.roster,{**self.roster[0],'binding':benign}]
        same = self.row(20,20,['q0','q1'])
        labels = {**self.truth,'intervals':[self.truth['intervals'][0],
                  {**self.truth['intervals'][0],'binding':benign,'context':'benign','context_evidence_id':'benign',
                   'phase':'q0','phase_evidence_id':'phase_q0'}]}
        for k in ('benign','phase_q0'):
            labels['evidence'][k]['binding']=benign
        result = evaluate(enrollment,[same,{**same,'binding':benign}],labels)
        for stratum in ('incident','benign'):
            m = result['by_context'][stratum]
            self.assertEqual((m['known_phase_ticks'],m['known_set_contains_truth'],m['known_singleton_correct']),(2,1,0))
            self.assertIsNone(m['singleton_accuracy_among_known_singletons'])
        self.assertEqual(result['by_context']['unknown']['enrolled_ticks'],6)

    def test_same_file_or_source_cannot_establish_both_or_operating_and_reference(self):
        for k,v in [('source_id','queue'),('source_id','external_case'),('sha256','a'*64)]:
            with self.subTest(change=k,value=v):
                refs = {**self.truth['evidence'],'phase_q2':{**self.truth['evidence']['phase_q2'],k:v}}
                with self.assertRaises(ValueError):
                    evaluate(self.roster,[],{**self.truth,'evidence':refs})

    def test_without_labels_and_when_observation_begins_mid_phase(self):
        self.assertIsNone(evaluate(self.roster,[],[])['by_context']['all']['singleton_accuracy_all_known'])
        left_censored = {**self.truth,'intervals':[self.interval(0,20,'q1'),self.interval(20,53,'q1')]}
        out = evaluate(self.roster,[self.row(10,10,['q1'])],left_censored)['phase_episodes']
        self.assertEqual((out['labeled'],out['known_onset'],out['undetected']),(1,0,0))
        self.assertIsNone(out['median_issue_delay_ns_conditional_on_known_detected_onset'])

    def test_short_true_episode_with_no_grid_point_stays_undetected(self):
        result = evaluate(self.roster,[],{**self.truth,'intervals':[self.interval(1,7,'q1',True)]})
        self.assertEqual(result['phase_episodes']['undetected'],1)
        self.assertEqual(result['phase_episodes']['with_enrolled_tick'],0)

    def test_only_retrospective_mode_allows_explicitly_unknown_issuance(self):
        unknown = self.row(10,None,['q1'])
        with self.assertRaises(ValueError):
            evaluate(self.roster,[unknown],self.truth)
        with self.assertRaises(ValueError):
            evaluate(self.roster,[],[],timing_mode='simulation')
        for invalid in (-1,9,False):
            with self.assertRaises(ValueError):
                evaluate(self.roster,[self.row(10,invalid,['q1'])],self.truth,timing_mode='retrospective')
        result = evaluate(self.roster,[unknown],self.truth,timing_mode='retrospective')
        counts = result['by_context']['all']
        self.assertEqual((counts['recorded_ticks'],counts['issued_ticks'],counts['unknown_issue_ticks']),(1,0,1))
        self.assertEqual((counts['missing'],counts['known_singleton_correct']),(4,1))
        self.assertEqual(counts['record_coverage'],1/5)
        self.assertIsNone(counts['issuance_coverage'])
        self.assertIsNone(counts['mean_set_size_known_issued'])
        self.assertEqual(counts['mean_set_size_known_recorded'],1)
        episodes = result['phase_episodes']
        self.assertEqual((episodes['undetected'],episodes['first_correct_issue_timing_unknown']),(2,1))
        self.assertIsNone(episodes['records'][0]['issued_before_annotated_end'])
        self.assertIsNone(episodes['median_issue_delay_ns_conditional_on_known_detected_onset'])

    def test_mixed_issue_timing_never_attributes_a_later_measured_delay_to_the_first_detection(self):
        for rows,expected in (([self.row(10,None,['q1']),self.row(20,21,['q1'])],None),
                              ([self.row(10,11,['q1']),self.row(20,None,['q1'])],11)):
            result = evaluate(self.roster,rows,self.truth,timing_mode='retrospective')
            self.assertEqual(result['phase_episodes']['records'][0]['first_correct_singleton_issued_ns'],expected)

    def test_manifest_digest_and_underlying_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp)
            def put(name, raw):
                (folder/name).write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()
            refs={}
            for name,record in self.truth['evidence'].items():
                filename=f'{name}.txt'
                digest=put(filename,f'unit test only {name}'.encode())
                refs[name]={**record,'file':filename,'sha256':digest}
            truth={**self.truth,'evidence':refs,'online_evidence':{}}
            for ref in self.truth['online_source_ids']:
                name=f'online_{ref}.txt'
                truth['online_evidence'][ref]={'source_id':ref,'file':name,'sha256':put(name,ref.encode())}
            files={'roster.json':put('roster.json',json.dumps(self.roster).encode()),
                   'predictions.jsonl':put('predictions.jsonl',json.dumps(self.row(10,11,['q1'])).encode()),
                   'truth.json':put('truth.json',json.dumps(truth).encode())}
            manifest={'profile':'Lab02-phase-review/1','files_sha256':files}
            pin=put('manifest.json',json.dumps(manifest).encode())
            self.assertEqual(score_archive(folder,pin)['by_context']['incident']['known_singleton_correct'],1)
            put('incident.txt',b'changed')
            with self.assertRaises(ValueError):
                score_archive(folder,pin)

    def test_strict_archive_derives_labels_and_onset_from_primary_record(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            def put(name, value):
                data = json.dumps(value).encode()
                (root/name).write_bytes(data)
                return hashlib.sha256(data).hexdigest()

            refs = {}
            for kind,ref,value,authority in [('phase_review','phase_q1','q1','reviewer 1'),
                                              ('context_review','incident','incident','reviewer 2')]:
                row = dict(kind=kind, value=value, binding=self.bind, start_ns=7, end_ns=28)
                if kind=='phase_review':
                    row['onset_ns'] = 7
                name = ref + '.json'
                digest = put(name, dict(profile='Lab02-independent-attestation/1',source_id=ref+'-source',
                                        authority=authority,assertions={ref:row}))
                refs[ref] = dict(file=name, sha256=digest)

            truth = {'evidence':refs, 'intervals':[self.interval(7,28,'q1',True)],
                     'online_source_ids':['queue'], 'online_evidence':{}}
            roster_pin = put('roster.json',self.roster)
            prediction = {**self.row(10,11,['q1']), 'context_only_phases':['q1','q2'], 'evidence_ids':[]}
            pred_pin = put('predictions.jsonl',prediction)
            def score(**kwargs):
                pins = {'truth.json':put('truth.json',truth), 'roster.json':roster_pin, 'predictions.jsonl':pred_pin}
                manifest = put('manifest.json',{'profile':'Lab02-phase-review/2','files_sha256':pins})
                return score_archive(root,manifest,**kwargs)

            self.assertEqual(score()['phase_episodes']['known_onset'],1)
            self.assertEqual(score(paired=True)['paired_correct_singleton']['only_context_and_work'],1)
            separate = {'profile':'Lab02-phase-review/2', 'layout':'separate',
                        'files_sha256':{'truth.json':put('truth.json',truth),'roster.json':roster_pin,
                                        'predictions.jsonl':pred_pin}}
            result = score_archive(root,put('manifest.json',separate),paired=True)
            self.assertEqual(result['context_only']['by_context']['all']['unknown_issue_ticks'], 1)
            self.assertEqual(result['context_and_work']['by_context']['all']['issued_ticks'], 1)
            truth['intervals'][0]['phase'] = 'q2'
            refs['phase_q1']['value'] = 'q2'
            with self.assertRaisesRegex(ValueError,'differs from primary assertion'):
                score()
            del refs['phase_q1']['value']
            with self.assertRaisesRegex(ValueError,'mislabeled'):
                score()
            truth['intervals'] = [self.interval(9,28,'q1',True)]
            with self.assertRaisesRegex(ValueError,'claimed onset'):
                score()
            truth['intervals'][0]['onset_confirmed'] = False
            self.assertEqual(score()['phase_episodes']['known_onset'],0)
            truth['evidence']['renamed_ref'] = truth['evidence'].pop('phase_q1')
            truth['intervals'][0]['phase_evidence_id'] = 'renamed_ref'
            with self.assertRaisesRegex(ValueError,'missing or malformed attested assertion'):
                score()


if __name__ == '__main__':
    unittest.main()
