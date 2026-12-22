"""No assertion about a task purpose is itself an explicit source contract."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
from unittest import TestCase

from . import task_stream as stream
from .relation import PHASES
from .task_assignment import register_unclassified
from .task_replay import TaskPhaseObserver, replay
from .task_support import support_blocks
from .test_service_queue import SOURCES, joint
from .test_task_service import IDENTITY, KEY, feed


CLOSED = list(PHASES)
BARE = {k:v for k,v in SOURCES.items() if k!='context'}
BARE['owner'] = dict(BARE['owner'],without_purpose=True)


def trace(q, v=1):
    return [register_unclassified(IDENTITY,f'op-{v}',v,10*v-8), *joint(q,v)[2:]]


def new(registry=BARE):
    return TaskPhaseObserver(KEY, registry, measured_work=True)


class NoPurpose(TestCase):
    def test_scoped_ambiguity_live_and_archived(self):
        batches = [(i*10, [(i*10-1,json.dumps(e)) for e in trace(q,i)],None)
                   for i,q in enumerate(PHASES[1:],1)]
        config = dict(IDENTITY, profile=stream.WORK_CONFIG, period_ns=10, tick_count=5, sources=BARE)
        capture = stream.InputCapture()
        outputs = list(stream.decisions(new(),BARE,capture.observe(batches),measured=True))
        with TemporaryDirectory() as folder:
            pin = capture.write(Path(folder),config,0)
            self.assertEqual(list(replay(folder,pin)),outputs)
        for q,row in zip(PHASES[1:],outputs,strict=True):
            self.assertEqual(row['phases'],['q0',q])
            self.assertEqual(row['context_only_phases'],CLOSED)
            self.assertIsNone(row['valid_until_ns'])
            self.assertIn('ambiguous_phase',support_blocks(dict(row, type='decision',
                                                                observer_profile=stream.WORK_VERSION)))

    def test_cannot_downgrade_required_context(self):
        for src,events in [(SOURCES,joint('q3')[1:]),(BARE,joint('q3')[1:]),(SOURCES,trace('q3'))]:
            observer = new(src)
            feed(observer,events,9)
            self.assertEqual(observer.decide(10)['phases'],CLOSED)
        observer = new()
        feed(observer,trace('q5'))
        observer.decide(10)
        feed(observer,joint('q3',2)[1:],19)
        self.assertEqual(observer.decide(20)['phases'],CLOSED)

    def test_contract_must_be_explicit_and_isolated(self):
        for source in (dict(BARE,context=SOURCES['context']),dict(BARE,owner=SOURCES['owner']),
                       dict(BARE,runtime=dict(BARE['runtime'],without_purpose=True)),
                       dict(BARE,owner=dict(BARE['owner'],without_purpose=1)),
                       {k:v for k,v in BARE.items() if k in ('owner','runtime')}):
            with self.assertRaises(ValueError):
                new(source)
        with self.assertRaises(ValueError):
            feed(new(),joint('q4'))

    def test_all_measurements_needed_including_owner(self):
        events = trace('q5')
        for i in range(len(events)):
            observer = new()
            feed(observer,events[:i]+events[i+1:])
            self.assertEqual(observer.decide(10)['phases'],CLOSED)
        observer = new()
        feed(observer,events[:-1])
        feed(observer,events[-1:],10)
        self.assertEqual(observer.decide(10)['phases'],CLOSED)
        self.assertEqual(observer.decide(11)['phases'],['q0','q5'])
        self.assertEqual(observer.decide(42)['phases'],CLOSED)
