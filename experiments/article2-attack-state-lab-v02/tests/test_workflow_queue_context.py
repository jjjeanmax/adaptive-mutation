"""Fixture-only passive context join; labels here are never experimental results."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from workflow_queue_context.score import PROFILE, STREAM_SHA, score
from workflow_queue_v2.stream import MODEL_SHA, PERIOD_NS, POLICY_SHA, VERSION


class ArchiveFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        sid = 'a'*32
        self.binding = ['run',2,sid,'boot','CLOCK_MONOTONIC',3,4,0]
        self.key = dict(binding=self.binding,entity_id='fixture',scope_id='service',session_epoch_id='episode-1')
        self.end = 3*PERIOD_NS+1
        self.registration = [{**self.key,'end_ns':self.end,'complete_session':True}]
        self.work = [{**self.key,'code':code,'start_ns':0,'end_ns':self.end,'value':value,'evidence_id':'work'}
                     for code,value in [('A',1),('B',0)]]
        self.context = [{**self.key,'start_ns':0,'end_ns':2*PERIOD_NS,'value':'incident','evidence_id':'case'}]
        self.ready = dict(type='ready',stream_version=VERSION,binding=self.binding, model_sha256=MODEL_SHA,
                          policy_sha256=POLICY_SHA,stream_sha256=STREAM_SHA,period_ns=PERIOD_NS,max_age_ns=18_000_000)
        row = dict(type='decision',stream_version=VERSION,binding=self.binding,point={'A':0,'B':0},
                   tick_id=f'g002/{sid}/{PERIOD_NS}',tick_ns=PERIOD_NS,age_ns=None,
                   reason='no_received_sample',decision_basis='train_prevalence',measured_probability={'A':None,'B':None},
                   assumed_prevalence={'A':347/2016,'B':348/1999})
        fresh = dict(row,tick_ns=2*PERIOD_NS,tick_id=f'g002/{sid}/{2*PERIOD_NS}',age_ns=1000,reason=None,
                     decision_basis='fresh_queue',point={'A':1,'B':1},measured_probability={'A':.8,'B':.8},
                     assumed_prevalence=None)
        self.events = [self.ready,row,fresh]

    def store(self):
        def write(name,data):
            (self.root/name).write_bytes(data)
            return sha256(data).hexdigest()
        pins = {k+'.json':write(k+'.json',json.dumps(getattr(self,k)).encode())
                for k in ('work','context','registration')}
        pins['predictions.jsonl']=write('predictions.jsonl',b''.join(json.dumps(x).encode()+b'\n' for x in self.events))
        refs = {tag:{'kind':kind,'file':tag+'.fixture','sha256':write(tag+'.fixture',('fixture '+tag).encode())}
                for tag,kind in [('work','independent_work_review'),('case','incident_review'),('routine','benign_review')]}
        return write('manifest.json',json.dumps(dict(profile=PROFILE,files_sha256=pins,evidence=refs)).encode())

    def test_denominators_include_missing_rows_unknown_and_gaps(self):
        s=score(self.root,self.store())
        self.assertEqual((s['registered_sessions'],s['registered_ticks'],s['issued_ticks']),(1,3,2))
        ticks=s['ticks_by_context']
        self.assertEqual(ticks['incident']['work']['A']['FN'],1)
        self.assertEqual(ticks['unknown']['work']['A']['positive_without_prediction'],1)
        self.assertEqual(ticks['unknown']['work']['A']['TP'],1)
        self.assertEqual(ticks['all']['work']['A']['recall_all_known_positive_ticks'],1/3)
        self.assertEqual(ticks['all']['telemetry'],{'no_received_sample':1,'fresh_queue':1,'missing_prediction':1})
        self.assertEqual(s['whole_sessions_by_context']['unknown']['B']['whole_negative'],1)
        self.assertEqual(s['whole_sessions_by_context']['all']['B']['with_any_positive_prediction'],1)
        self.assertEqual(s['whole_sessions_by_context']['all']['B']['with_missing_predictions'],1)

    def test_benign_requires_verified_coverage_and_partial_session_is_not_whole_negative(self):
        self.context=[dict(self.context[0],value='benign',end_ns=self.end,evidence_id='routine')]
        self.work=self.work[1:]
        self.registration[0]['complete_session']=False
        s=score(self.root,self.store())
        self.assertEqual(s['ticks_by_context']['benign']['work']['A']['unknown_work_by_answer'],{'1':1,'0':1,'missing':1})
        self.assertEqual(s['whole_sessions_by_context']['benign']['B']['unknown_whole_work'],1)
        self.context[0]['evidence_id']='case'
        with self.assertRaises(ValueError): score(self.root,self.store())

    def test_duplicate_identity_and_wrong_scope_or_epoch_rejected(self):
        for field,value in [('scope_id','other'),('session_epoch_id','different'),('entity_id','someone')]:
            with self.subTest(field=field):
                original=self.context[0][field]
                self.context[0][field]=value
                with self.assertRaises(ValueError): score(self.root,self.store())
                self.context[0][field]=original
        self.events.append(self.events[-1])
        with self.assertRaises(ValueError): score(self.root,self.store())
        self.events.pop()
        self.context.append(dict(self.context[0]))
        with self.assertRaises(ValueError): score(self.root,self.store())
        self.context.pop()
        self.registration.append(dict(self.registration[0]))
        with self.assertRaises(ValueError): score(self.root,self.store())

    def test_file_pin_and_evidence_pin_mismatch(self):
        pin=self.store()
        (self.root/'work.fixture').write_bytes(b'changed')
        with self.assertRaises(ValueError): score(self.root,pin)
        pin=self.store()
        (self.root/'work.json').write_text('[]')
        with self.assertRaises(ValueError): score(self.root,pin)

