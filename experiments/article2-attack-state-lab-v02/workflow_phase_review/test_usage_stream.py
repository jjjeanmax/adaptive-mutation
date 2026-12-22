"""Streaming receipt cutoffs, missing records and sealed replay for applied fields."""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from . import task_stream as stream
from .change_trial.eve_usage_stream import SOURCES, evaluate
from .relation import PHASES
from .task_assignment import register_unclassified
from .task_replay import TaskPhaseObserver, replay
from .test_task_service import IDENTITY, KEY
from .usage_stream import ORDER, DRAFT, SAVED


def trace(part=1, fixed=True):
    token = 'operation'
    offset = 10*(part-1)
    events = [] if part>1 else [(1,register_unclassified(IDENTITY,token,1,1))]
    work = dict(operation_id=token,operation_version=1)
    link = dict(work,transaction=f'tx{part}',part=part)

    def push(source,stamp,**data):
        stamp += offset
        kind, = SOURCES[source]['kinds']
        body = dict(IDENTITY,source_id=source,kind=kind,asof_ns=stamp,**data)
        events.append((stamp,dict(evidence_id=f'{source}-{part}',source_id=source,body=body)))

    push('order',2,**link,fields=[dict(column='identifier',expected='a'*64,alternate='b'*64),
                                 dict(column='value',expected='c'*64,alternate='d'*64)])
    for source,stamp in (('writer',4),('receiver',6)):
        value='a' if source=='receiver' and fixed else 'b'
        push(source,stamp,**link,fields=[dict(slot=f'x{part}',digest=value*64),
                                        dict(slot=f'y{part}',digest='c'*64)])
    push('execution',7,**work)
    push('queue',7,complete=True,items=[dict(operation_id=token,resource_kind='file',
                                            admitted_units=3,remaining_units=3-part)])
    return events


class UseAtReceiver(TestCase):
    def test_archive_has_same_cut_and_no_role_on_input(self):
        capture = stream.InputCapture()
        opts = dict(IDENTITY,profile=stream.WORK_CONFIG,period_ns=10,tick_count=2,sources=SOURCES)
        batches = [(part*10,[(a,json.dumps(e)) for a,e in trace(part,part==1)],None) for part in (1,2)]
        obs = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
        result = list(stream.decisions(obs,SOURCES,capture.observe(batches),measured=True))
        with TemporaryDirectory() as folder:
            pin = capture.write(Path(folder),opts,0)
            self.assertEqual(list(replay(folder,pin)),result)
        self.assertTrue(result[0]['usage']['corrected'])
        self.assertFalse(result[1]['usage']['corrected'])
        self.assertEqual(result[1]['usage']['conditional_roles'],['q0','q3'])
        for r in result:
            self.assertEqual(r['phases'],list(PHASES))
            self.assertIsNone(r['valid_until_ns'])
            self.assertFalse(r['automatic_defender_action_authorized'])

    def test_future_or_missing_field_cannot_renew_first_part(self):
        events = trace()+trace(2)
        receiver = events.pop(8)
        events.append((20,receiver[1]))
        early, late = evaluate(events,[20,21])
        self.assertNotIn('usage',early)
        self.assertNotIn('usage',late)  # newer execution observation needed
        self.assertNotIn('usage',evaluate(events[:-1],[20])[0])
        events = trace()
        self.assertNotIn('usage',evaluate(events,[7])[0])
        self.assertEqual(evaluate(events,[8])[0]['usage_status'],'observed')
        self.assertNotIn('usage',evaluate(events,[5_000_000_008])[0])

    def test_source_controls_and_untrusted_fields(self):
        for sid in ('receiver','order','writer','execution','queue'):
            self.assertNotIn('usage',evaluate(trace(),[10],sid)[0])
        for leak in ('role','mode','applied','truth','choices'):
            events = trace()
            events[2][1]['body'][leak]='q5'
            r = evaluate(events,[10])[0]
            self.assertEqual(r['input_error'],'invalid_registration')
            self.assertNotIn('usage',r)
        for k in ('receiver','order','writer'):
            registry = deepcopy(SOURCES)
            registry[k]['kinds']=[ORDER,DRAFT,SAVED]
            with self.assertRaises(ValueError):
                TaskPhaseObserver(KEY,registry,measured_work=True)

    def test_stale_reference_or_slot_reuse(self):
        for field,value in [('transaction','another'),('operation_id','another'),
                            ('task_id','foreign'),('operation_version',2),('part',2)]:
            events = trace()
            events[3][1]['body'][field]=value
            self.assertNotIn('usage',evaluate(events,[10])[0])
        seq = trace()+trace(2)
        for i in (7,8):
            seq[i][1]['body']['fields'][0]['slot']='x1'
        self.assertEqual(evaluate(seq,[10,20])[1]['usage_status'],'conflict')
        seq = trace()
        seq[3][1]['body']['fields'][0]['digest']='c'*64
        self.assertNotIn('usage',evaluate(seq,[10])[0])
        seq = trace()
        seq[3][1]['body']['fields'].reverse()
        self.assertIn('usage',evaluate(seq,[10])[0])
