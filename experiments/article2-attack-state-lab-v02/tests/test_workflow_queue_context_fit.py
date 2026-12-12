"""Passive importer exercised with the actual stdout serializer and released fitted stream."""
import contextlib
from hashlib import sha256
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from workflow_queue_admission_fit.stream import FittedStream
from workflow_queue_context import fitted
from workflow_queue_context.score import score
from workflow_queue_v2.stream import PERIOD_NS, publish


class FittedArchive(unittest.TestCase):
    def test_external_witness_and_independent_labels(self):
        with TemporaryDirectory() as work:
            root=Path(work)
            def put(name,data):
                raw=data if type(data) is bytes else json.dumps(data).encode()
                (root/name).write_bytes(raw)
                return sha256(raw).hexdigest()

            stream=FittedStream('s','epoch','boot',0,publish)
            binding=list(stream.binding)
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                publish(dict(type='ready',version=stream.version,binding=binding,period_ns=PERIOD_NS))
                snapshot=dict(type='snapshot',binding=binding,source_ns=5,revision=1,complete=True,
                              items=[['A','key',3,['s','epoch','A','key',3,5,1]]])
                self.assertEqual(stream.ingest(snapshot,6),'queued')
                stream.advance(2*PERIOD_NS)
                publish(dict(type='stopped',binding=binding,status='stopped'))
            key=dict(binding=binding,entity_id='fixture',scope_id='queue',session_epoch_id='epoch')
            end=3*PERIOD_NS+1
            reg=[dict(key,end_ns=end,complete_session=True)]
            labels=[dict(key,code=c,start_ns=0,end_ns=end,value=v,evidence_id='caller') for c,v in [('A',1),('B',0)]]
            context=[dict(key,start_ns=0,end_ns=2*PERIOD_NS,value='benign',evidence_id='review')]
            refs={k:{'kind':kind,'file':k+'.fixture','sha256':put(k+'.fixture',k.encode())} for k,kind in
                  [('caller','independent_work_review'),('review','benign_review')]}
            stdout=out.getvalue().encode()
            pins={'registration.json':put('registration.json',reg),'work.json':put('work.json',labels),
                  'context.json':put('context.json',context),'predictions.jsonl':put('predictions.jsonl',stdout)}
            witness=dict(profile='W-Q4-L-stdout-attestation/1',stream_version=stream.version,files_sha256=fitted.PINS,
                         predictions_sha256=pins['predictions.jsonl'],ready_bindings=[binding])
            def run():
                pins[fitted.ARCHIVE_WITNESS]=put(fitted.ARCHIVE_WITNESS,witness)
                pin=put('manifest.json',dict(profile=fitted.PROFILE,files_sha256=pins,evidence=refs))
                return score(root,pin)
            report=run()
            self.assertEqual((report['registered_ticks'],report['issued_ticks']),(3,2))
            ticks=report['ticks_by_context']
            self.assertEqual(ticks['benign']['work']['A']['TP'],1)
            self.assertEqual(ticks['unknown']['work']['A']['FN'],1)
            self.assertEqual(ticks['unknown']['work']['A']['positive_without_prediction'],1)
            self.assertEqual(ticks['incident']['work']['A']['ticks'],0)
            self.assertEqual(ticks['all']['telemetry'],{'observed_census':1,'no_fresh_census':1,'missing_prediction':1})
            witness['ready_bindings']=[['other',*binding[1:]]]
            with self.assertRaises(ValueError):
                run()
            witness['ready_bindings']=[binding]
            witness['files_sha256']={**fitted.PINS,'workflow_queue_admission_fit/frozen.json':'0'*64}
            with self.assertRaises(ValueError):
                run()
            witness['files_sha256']=fitted.PINS
            pins['predictions.jsonl']=put('predictions.jsonl',stdout+b'\n')
            with self.assertRaises(ValueError):
                run()
            fields=[json.loads(line) for line in stdout.splitlines()]
            fields[1]['issued_ns']=0
            pins['predictions.jsonl']=put('predictions.jsonl',b''.join(json.dumps(r).encode()+b'\n' for r in fields))
            witness['predictions_sha256']=pins['predictions.jsonl']
            with self.assertRaises(ValueError):
                run()
