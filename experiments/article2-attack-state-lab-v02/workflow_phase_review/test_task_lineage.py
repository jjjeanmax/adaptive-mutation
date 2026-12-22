"""Software checks on invented records. No production ground truth or live delay."""
from copy import deepcopy
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from . import external_gate as gate, task_lineage as link, task_stream, test_secondary_flow as flow
from .task_assignment import register_unclassified
from .task_replay import TaskPhaseObserver, replay
from .task_support import support_blocks
from .holder_report import aggregate
from .relation import PHASES
from .test_task_service import KEY, IDENTITY, feed, ORDINARY

ROLES = dict(orders=link.ORDERS,anchors=link.ANCHORS,dispatch=link.DISPATCH,
             process=link.RUNTIME,audit=link.AUDIT)
SOURCES = {k:v for k,v in flow.REGISTRY.items() if k!='context'}
SOURCES['owner'] = dict(SOURCES['owner'],without_purpose=True)
SOURCES.update({k:dict(kinds=[v],max_age_ns=40) for k,v in ROLES.items()})


def linked(series):
    # A test fixture author supplies both sides. Use no part of this helper in an experiment.
    first, reg = (e['body'] for e in series[:2])
    identity = {k:reg[k] for k in ('binding','task_id')}
    token,v,start = (reg[k] for k in ('operation_id','operation_version','asof_ns'))
    unassigned = register_unclassified(identity,token,v,start)
    prefix = reg['task_id']+'-'+str(v)+'-'
    root = prefix+'invocation'
    other = prefix+'control'
    regular = first['kind']==ORDINARY
    audit = []
    for part in series[-1]['body']['items']:
        audit.append(dict(id=part['id'],part=part['part'],observed_ns=part['used_ns'],
                          input_digest=part['query_digest'] or part['stored_digest'],
                          found_ids=deepcopy(part['matches']),write_id=part['object_id']))
    payloads = dict(orders=[dict(root=root if regular else other,ticket='ticket',approved_ns=start-2)],
                    anchors=[dict(root=other if regular else root,case_ref='case',confirmed_ns=start+1)],
                    dispatch=[dict(root=root,job=prefix+'job',sent_ns=start-1,exclusive=True)],
                    process=[dict(root=root,process=prefix+'process',started_ns=start,isolated=True)],audit=audit)
    batch = [unassigned, *series[2:]]
    for src,kind in ROLES.items():
        b = dict(identity,source_id=src,kind=kind,asof_ns=series[-1]['body']['asof_ns'],
                 operation_id=token,operation_version=v,complete=True,items=payloads[src])
        batch.append(dict(evidence_id=prefix+src,source_id=src,body=b))
    return batch


def sample(phase, v=1):
    return linked(flow.stream(phase,v))


def find(batch,src):
    return next(e for e in batch if e['source_id']==src)['body']


def decide(batch):
    observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
    feed(observer,batch)
    return dict(observer.decide(10),type='decision',observer_profile=task_stream.WORK_VERSION)


class TestTaskLineage(unittest.TestCase):
    def test_six_by_six(self):
        for a,b in product(PHASES,repeat=2):
            observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
            for i,p in enumerate((a,b),1):
                batch = sample(p,i)
                self.assertFalse(any(set(e['body']) & {'phase','role','label'} for e in batch))
                feed(observer,batch,i*10-1)
                row = dict(observer.decide(i*10),type='decision',observer_profile=task_stream.WORK_VERSION)
                self.assertEqual(row['phases'],[p],row)
                self.assertEqual(support_blocks(row),[],row)
                self.assertEqual(row['unbound']['phases'],list(PHASES))
                self.assertEqual(row['context_only_phases'],['q0'] if p=='q0' else list(PHASES[1:]))

    def test_consistent_substitution_and_common_cause(self):
        for correct,wrong in [('q3','q5'),('q5','q3')]:
            for src in ('audit','sink'):
                batch = sample(correct)
                find(batch,src)['items'] = find(sample(wrong),src)['items']
                row = decide(batch)
                self.assertEqual(row['phases'],list(PHASES))
                self.assertEqual(row['reason'],'outcome_disagreement')
                self.assertIsNone(row['valid_until_ns'])
            # Both faulty observers can still be wrong together.
            find(batch,'audit')['items'] = find(sample(wrong),'audit')['items']
            self.assertEqual(decide(batch)['phases'],[wrong])

    def test_missing_grant_never_establishes_incident(self):
        for p in PHASES:
            batch = sample(p)
            for src in ('orders','anchors'):
                find(batch,src)['items'] = []
            self.assertEqual(decide(batch)['phases'],['q0',p if p!='q0' else 'q3'])
        for src in ROLES:
            for p in PHASES:
                batch = sample(p)
                find(batch,src)['complete'] = False
                self.assertEqual(decide(batch)['phases'],list(PHASES))
                self.assertEqual(decide([e for e in batch if e['source_id']!=src])['phases'],list(PHASES))

    def test_mixed_execution_cannot_prove_exclusivity(self):
        for p in PHASES:
            for src,key in [('dispatch','exclusive'),('process','isolated')]:
                batch = sample(p)
                find(batch,src)['items'][0][key] = False
                self.assertEqual(decide(batch)['phases'],['q0','q3' if p=='q0' else p])

    def test_crossed_references(self):
        for p in ('q0','q3','q5'):
            for source in ('dispatch','process','orders' if p=='q0' else 'anchors'):
                batch = sample(p)
                find(batch,source)['items'][0]['root'] = 'another'
                self.assertIn('q0',decide(batch)['phases'])
                self.assertGreater(len(decide(batch)['phases']),1)
            batch = sample(p)
            for src in ('orders','anchors'):
                find(batch,src)['items'][0]['root'] = find(batch,'process')['items'][0]['root']
            row = decide(batch)
            self.assertEqual(row['lineage_status'],'conflict')
            self.assertGreater(len(row['phases']),1)
            self.assertIsNone(row['valid_until_ns'])

    def test_unavailable_then_current_then_expired(self):
        for p in PHASES:
            batch = sample(p)
            observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
            feed(observer,[e for e in batch if e['source_id']!='anchors'])
            before = observer.decide(10)
            feed(observer,[e for e in batch if e['source_id']=='anchors'],10)
            self.assertEqual(observer.decide(11)['phases'],[p])
            self.assertEqual(before['phases'],list(PHASES))
            self.assertGreater(len(observer.decide(47)['phases']),1)

    def test_late_attribution_and_disappearing_anchor(self):
        batch = sample('q3')
        observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
        early = deepcopy(batch)
        find(early,'anchors')['items'] = []
        feed(observer,early)
        before = observer.decide(10)
        for cut in (11,14):
            renewed = deepcopy(batch[1:])
            find(renewed,'anchors')['items'][0]['confirmed_ns'] = 10
            if cut==14:
                find(renewed,'anchors')['items'] = []
            for entry in renewed:
                entry['evidence_id'] += '-at-'+str(cut)
                entry['body']['asof_ns'] = cut
            feed(observer,renewed,cut+1)
            after = observer.decide(cut+2)
            self.assertEqual(after['phases'],['q3'] if cut==11 else list(PHASES))
        self.assertEqual(before['phases'],['q0','q3'])

    def test_partial_positive_cannot_be_erased_by_a_complete_cut(self):
        for phase,src in (('q0','anchors'),('q3','orders'),('q5','orders'),
                          ('q3','dispatch'),('q5','process')):
            batch = sample(phase)
            late = deepcopy(next(e for e in batch if e['source_id']==src))
            late['evidence_id'] += '-partial'
            late['body'].update(asof_ns=6,complete=False)
            item = late['body']['items'][0]
            if src in ('anchors','orders'):
                item['root'] = find(batch,'dispatch')['items'][0]['root']
            elif src=='dispatch':
                item['exclusive'] = False
            else:
                item['isolated'] = False
            for delayed in (True,False):
                with self.subTest(phase=phase,source=src,delayed=delayed):
                    observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
                    if not delayed:
                        feed(observer,[late],8)
                    feed(observer,batch,9)
                    if delayed:
                        feed(observer,[late],10)
                        first = observer.decide(10)
                        self.assertEqual(first['phases'],[phase])
                        self.assertNotIn(late['evidence_id'],first['evidence_ids'])
                    after = observer.decide(11)
                    self.assertEqual(after['phases'],list(PHASES))
                    self.assertIsNone(after['valid_until_ns'])
                    self.assertIn(late['evidence_id'],after['evidence_ids'])

    def test_partial_omission_is_not_a_contradiction(self):
        for src in ROLES:
            batch = sample('q5')
            partial = deepcopy(next(e for e in batch if e['source_id']==src))
            partial['evidence_id'] += '-partial'
            partial['body'].update(asof_ns=6,complete=False,items=[])
            self.assertEqual(decide([*batch,partial])['phases'],['q5'])

    def test_certificate_and_registry(self):
        for p in PHASES:
            row = decide(sample(p))
            for k in ('lineage_evidence','lineage_mode','lineage_status','secondary_mode'):
                bad = deepcopy(row)
                del bad[k]
                self.assertTrue(support_blocks(bad))
            for k in link.PARENTS:
                bad = deepcopy(row)
                del bad['lineage_evidence'][k]
                self.assertTrue(support_blocks(bad))
        for registry in [dict(SOURCES,context=flow.REGISTRY['context']),
                         {k:v for k,v in SOURCES.items() if k!='audit'}]:
            with self.assertRaises(ValueError):
                TaskPhaseObserver(KEY,registry,measured_work=True)
        for reg,profile in [(SOURCES,gate.JOINT_PROFILE),(flow.REGISTRY,link.PROFILE)]:
            with self.assertRaises(ValueError):
                gate.registered_sources(json.dumps(dict(profile=gate.REGISTRATION,sources=reg)).encode(),
                                        profile=profile)

    def test_live_and_sealed_prefix(self):
        batch = sample('q5')
        early = [(9,json.dumps(e)) for e in batch if e['source_id']!='anchors']
        late = [(10,json.dumps(e)) for e in batch if e['source_id']=='anchors']
        groups = [(10,early,None),(20,late,None)]
        config = dict(IDENTITY,profile=task_stream.WORK_CONFIG,period_ns=10,tick_count=2,sources=SOURCES)
        capture = task_stream.InputCapture()
        observer = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
        rows = list(task_stream.decisions(observer,SOURCES,capture.observe(groups),measured=True))
        self.assertEqual([r['phases'] for r in rows],[list(PHASES),['q5']])
        with TemporaryDirectory() as folder:
            pin = capture.write(Path(folder),config,0)
            self.assertEqual(list(replay(folder,pin)),rows)

    def test_sealed_holdout(self):
        fixture = flow.SecondaryFlowTests()
        self.addCleanup(fixture.doCleanups)
        trial = fixture.build_archive(registry=SOURCES,transform=linked,profile=link.PROFILE)
        report = trial.score()
        self.assertEqual(report['status'],'observed_cohort_meets_criteria',
                         (report['missing'],report['failed_observed_endpoints']))
        self.assertEqual(aggregate(report)['guaranteed_pairs'],{'q3':1,'q5':1})
        self.assertEqual(report['primary_records']['attribution']['confirmed_events'],35)
        self.assertEqual(aggregate(report)['profile'],link.PROFILE)
