"""One source registry across operation changes, with a sealed observation-only replay."""
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from . import task_stream as stream
from .matched_controls import QueueControls
from .receipt_work import _origin
from .relation import PHASES
from .task_replay import QUEUE, TaskPhaseObserver, read_observation, replay
from .task_service import RESOURCE
from .task_support import support_blocks
from .test_task_service import (KEY, IDENTITY, INCIDENT, ORDINARY, NOTICE, KINDS,
                               event, trace, feed)


SOURCES = {k:dict(kinds=[v], max_age_ns=40) for k,v in
           dict(KINDS, queue=QUEUE, history=RESOURCE).items()}
SOURCES['context'] = dict(kinds=[INCIDENT,ORDINARY,NOTICE],max_age_ns=40)


def joint(phase, version=1, context=None):
    item = {'q0':'items','q1':'items','q2':'access','q3':'items','q4':'channel','q5':'items'}[phase]
    start, cut = 10*version-8, 10*version-3
    ctx = context or (ORDINARY if phase=='q0' else INCIDENT)
    events = trace(item,version=version,context=(ctx,),start=start,stamp=cut)
    caller, target, zones = [ev['body']['items'] for ev in events[-3:]]
    items = []
    if phase in ('q3','q5'):
        caller[0]['src'] = target[0]['src'] = 'inside'
        zones[1]['zone'] = zones[2]['zone']
        if phase=='q5':
            caller[0]['fields'] = ['content']
            target[0]['items'] = [KEY[3]]
        items = [dict(operation_id=f'op-{version}', resource_kind='directory' if phase=='q3' else 'file',
                      admitted_units=3,remaining_units=1)]
    history = [dict(endpoint='store',scope=KEY[3],access_ns=start-1,target_ns=start-1)]
    events.extend([event(f'history-{version}','history',cut,kind=RESOURCE,operation_id=f'op-{version}',
                         operation_version=version,complete=True,items=history),
                   event(f'queue-{version}','queue',cut,kind=QUEUE,items=items,complete=True)])
    return events


def decide(events):
    observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
    feed(observer,events,9)
    return dict(observer.decide(10),type='decision',observer_profile=stream.WORK_VERSION)


class Combined(TestCase):
    def test_all_ordered_pairs_one_registry(self):
        for before, after in product(PHASES,repeat=2):
            with self.subTest(before=before,after=after):
                observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
                for i,phase in enumerate([before,after],1):
                    events = joint(phase,i)
                    feed(observer,events,10*i-1)
                    row = dict(observer.decide(10*i),type='decision',observer_profile=stream.WORK_VERSION)
                    self.assertEqual(row['phases'],[phase])
                    self.assertEqual(support_blocks(row),[])
                    if i>1:
                        self.assertTrue(all(not ref.endswith('-1') for ref in row['work_evidence_ids']))

    def test_receipt_and_matched_control(self):
        for phase in ('q3','q5'):
            controls = QueueControls(session_wide=True)
            for ctx in (ORDINARY,INCIDENT):
                events = joint(phase,context=ctx)
                observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
                for e in events:
                    controls.track(KEY,SOURCES,e,9)
                feed(observer,events,9)
                row = dict(observer.decide(10),type='decision',observer_profile=stream.WORK_VERSION)
                controls.observe(observer,row)
                self.assertEqual(row['phases'], ['q0' if ctx==ORDINARY else phase])
                self.assertEqual(support_blocks(row),[])
                if ctx == INCIDENT:
                    facts = {e['evidence_id']:read_observation(KEY,SOURCES,True,e['evidence_id'],e['source_id'],
                                                           e['body'],9,measured_work=True) for e in events}
                    self.assertEqual(_origin(row,phase,facts),'op-1')
                    self.assertIsNone(_origin(dict(row,service_queue_id='other'),phase,facts))
            a,b = controls.samples[KEY]
            self.assertEqual(a[-1],b[-1])

    def test_no_service_without_observed_empty_queue(self):
        for phase in ('q1','q2','q4'):
            self.assertNotEqual(decide(joint(phase)[:-1])['phases'], [phase])
            self.assertNotEqual(decide(joint(phase)[:-1]+joint('q5')[-1:])['phases'], [phase])

    def test_no_file_support_with_missing_mismatched_or_future_history(self):
        for phase,field in [('q3','access_ns'),('q5','target_ns')]:
            for changes in ({field:None},{field:2},{field:4},{'scope':'other'},{'endpoint':'other'}):
                events = joint(phase)
                events[-2]['body']['items'][0].update(changes)
                self.assertNotEqual(decide(events)['phases'],[phase])
            self.assertEqual(decide(joint(phase,context=NOTICE))['phases'],['q0',phase])
            for changes in ({'items':[]},{'complete':False},{'asof_ns':5}):
                events = joint(phase)
                events[-1]['body'].update(changes)
                self.assertNotEqual(decide(events)['phases'],[phase])
            events = joint(phase)
            events[-1]['body']['items'][0]['resource_kind'] = 'directory' if phase=='q5' else 'file'
            self.assertNotEqual(decide(events)['phases'],[phase])
            row = decide(joint(phase))
            for field in ('service_queue_id','service_evidence','snapshot_ns','queue_status','work_at_snapshot'):
                altered = dict(row)
                del altered[field]
                self.assertTrue(support_blocks(altered))

    def test_blind_replay_all_six(self):
        batches = [(i*10, [(i*10-1,json.dumps(e)) for e in joint(phase,i)],None)
                   for i,phase in enumerate(PHASES,1)]
        config = dict(IDENTITY, profile=stream.WORK_CONFIG, period_ns=10, tick_count=6, sources=SOURCES)
        capture = stream.InputCapture()
        observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
        outputs = list(stream.decisions(observer,SOURCES,capture.observe(batches),measured=True))
        with TemporaryDirectory() as folder:
            pin = capture.write(Path(folder),config,0)
            self.assertEqual(list(replay(folder,pin)),outputs)
        self.assertEqual([r['phases'] for r in outputs],[[p] for p in PHASES])
