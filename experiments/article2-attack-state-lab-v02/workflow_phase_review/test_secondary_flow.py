"""Hand-authored observations and reference intervals, never evidence of effectiveness."""
from copy import deepcopy
from itertools import product
import unittest

from . import external_gate as gate, test_primary_records as fixtures
from .relation import PHASES
from .task_assignment import make_registration
from .task_replay import TaskPhaseObserver
from .task_secondary import RETURN_FIELDS, SECONDARY_RESULTS
from .task_stream import WORK_VERSION
from .task_support import support_blocks
from .test_service_queue import SOURCES, joint
from .test_task_service import KEY, NOTICE, ORDINARY, INCIDENT, event, feed


REGISTRY = dict(SOURCES, returned=dict(kinds=[RETURN_FIELDS],max_age_ns=40),
                sink=dict(kinds=[SECONDARY_RESULTS],max_age_ns=40))


def stream(phase, version=1, context=None, key=KEY):
    file = phase in ('q0','q3','q5')
    ctx = context or (ORDINARY if phase=='q0' else INCIDENT)
    events = joint('q5' if file else phase,version,ctx)
    token = f'op-{key[5]}-{version}'
    cut = version*10-3
    outputs, consumed = [], []
    if file:
        tx = f'call-{version}-0'
        for part in (1,2):
            stamp = cut-5+2*part
            k, b = str(part)*64, str(part+2)*64
            outputs.append(dict(id=tx,part=part,returned_ns=stamp,key_digest=k,body_digest=b))
            query = phase!='q5'
            consumed.append(dict(id=tx,part=part,used_ns=stamp+1,
                                 query_digest=k if query else None, matches=['one'] if query else None,
                                 stored_digest=None if query else b,object_id=None if query else 'object'))
    for src,kind,rows in (('returned',RETURN_FIELDS,outputs),('sink',SECONDARY_RESULTS,consumed)):
        events.append(event(f'{src}-{version}',src,cut,kind=kind,operation_id=token,
                            operation_version=version,items=rows,complete=True))
    identity = dict(binding=list(key[:5]),task_id=key[5])
    for e in events:
        e['evidence_id'] = key[5]+'-'+e['evidence_id']
        e['body'].update(identity)
        if 'operation_id' in e['body']:
            e['body']['operation_id'] = token
        if e['source_id']=='queue' and e['body']['items']:
            e['body']['items'][0]['operation_id'] = token
    events[1] = make_registration(identity,token,version,cut-5,[events[0]])
    return events


def decide(events):
    observer = TaskPhaseObserver(KEY,REGISTRY,measured_work=True)
    feed(observer,events)
    return dict(observer.decide(10),type='decision',observer_profile=WORK_VERSION)


class SecondaryFlowTests(unittest.TestCase):
    def test_equal_file_calls_and_exclusive_context(self):
        same = stream('q3')
        self.assertEqual(same[:-1],stream('q5')[:-1])
        self.assertEqual(same[2:],stream('q0')[2:])
        for phase in ('q3','q5'):
            self.assertEqual(decide(stream(phase,context=NOTICE))['phases'],['q0',phase])
            self.assertEqual(decide(stream(phase,context=ORDINARY))['phases'],['q0'])
            self.assertEqual(decide(stream(phase)[:-1])['phases'],list(PHASES[1:]))

    def test_full_transition_matrix(self):
        for a,b in product(PHASES,repeat=2):
            observer = TaskPhaseObserver(KEY,REGISTRY,measured_work=True)
            for i,phase in enumerate((a,b),1):
                feed(observer,stream(phase,i),10*i-1)
                row = dict(observer.decide(10*i),type='decision',observer_profile=WORK_VERSION)
                self.assertEqual(row['phases'],[phase],(a,b,row))
                self.assertEqual(support_blocks(row),[],row)

    def test_changing_all_call_ids_does_not_restore_uniqueness(self):
        events = stream('q3')
        observer = TaskPhaseObserver(KEY,REGISTRY,measured_work=True)
        feed(observer,events)
        self.assertEqual(observer.decide(10)['phases'],['q3'])
        fresh = deepcopy(events[2:])
        for item in fresh:
            item['body']['asof_ns'] = 11
            item['evidence_id'] += '-fresh'
            for record in item['body'].get('items',[]):
                if 'id' in record:
                    record['id'] = 'another-call'
        feed(observer,fresh,12)
        self.assertEqual(observer.decide(13)['phases'],list(PHASES))

    def test_unavailable_mixed_and_conflicting_evidence(self):
        for n,k,v in ((-1,'part',1),(-1,'id','other'),(-2,'key_digest','3'*64),
                      (-1,'used_ns',6),(-1,'query_digest','0'*64),(-1,'matches',[])):
            events = stream('q3')
            events[n]['body']['items'][-1][k] = v
            if k=='part':
                with self.assertRaises(ValueError):
                    decide(events)
            else:
                self.assertEqual(decide(events)['phases'],list(PHASES if k=='id' else PHASES[1:]))
        events = stream('q3')
        events[-1]['body']['items'][1] = stream('q5')[-1]['body']['items'][1]
        mixed = decide(events)
        self.assertEqual(mixed['phases'],['q3','q5'])
        self.assertIsNone(mixed['valid_until_ns'])
        for src in ('sink','returned'):
            for change in (dict(complete=False),dict(asof_ns=8),dict(operation_id='other')):
                events = stream('q5')
                next(e for e in events if e['source_id']==src)['body'].update(change)
                self.assertGreater(len(decide(events)['phases']),1)
        events = stream('q3')
        observer = TaskPhaseObserver(KEY,REGISTRY,measured_work=True)
        feed(observer,events[:-1])
        feed(observer,events[-1:],10)
        self.assertEqual(observer.decide(10)['phases'],list(PHASES[1:]))
        self.assertEqual(observer.decide(11)['phases'],['q3'])
        self.assertGreater(len(observer.decide(48)['phases']),1)

    def build_archive(self, *, damaged=False):
        fixture = fixtures.PrimaryRecordTests()
        self.addCleanup(fixture.doCleanups)
        case = fixture.cohort()
        case.sources = deepcopy(REGISTRY)
        def enroll():
            for task,sid,stages in [('first','left',('q1','q2','q3')),('second','right',('q4','q5')),
                                    ('control','normal',('q0','q0'))]:
                key = ('host',sid,'epoch','resource','clock',task)
                identity = dict(binding=list(key[:5]), task_id=task)
                case.roster.append(dict(identity,origin_ns=0,period_ns=10,tick_count=len(stages)))
                observer = TaskPhaseObserver(key,case.sources,measured_work=True)
                for i,phase in enumerate(stages,1):
                    tick = i*10
                    series = stream(phase,i,key=key)
                    if damaged and phase=='q3':
                        series[-1]['body']['complete'] = False
                    for e in series:
                        ref,src,body = e['evidence_id'],e['source_id'],e['body']
                        name = ref+'.json'
                        received = body['asof_ns']+1
                        receipt = dict(identity,profile='Lab02-task-observation-receipt/1',source_id=src,
                                       evidence_id=ref,available_ns=received,observation_sha256=case.put(name,body))
                        case.online[ref] = dict(file=ref,observation_file=name,source_id=src,
                                                sha256=case.put(ref,receipt))
                        observer.receive(ref,src,body,received)
                    row = dict(observer.decide(tick),type='decision',observer_profile=WORK_VERSION,issued_ns=tick)
                    case.rows.append(row)
                    observed = dict(combined=row['phases'],context=row['context_only_phases'])
                    case.receipts.append(dict(identity,tick_ns=tick,received_ns=tick,receiver_clock_domain='clock',
                                              observed_phase_sets=observed))
                    context = 'benign' if phase=='q0' else 'incident'
                    interval = dict(identity,start_ns=tick-9,end_ns=tick+1)
                    suffix = '-'+task+'-'+str(i)
                    for kind,value in (('context_review',context),('phase_review',phase)):
                        case.assertions[kind][kind+suffix] = dict(interval,kind=kind,value=value)
                    case.intervals.append(dict(interval,context=context,phase=phase,
                                               context_evidence_id='context_review'+suffix,
                                               phase_evidence_id='phase_review'+suffix))
            case.attach_digests()
        fixture.cohort = lambda:case
        case.matched_sample = enroll
        fixture.prepare()
        case.score_cohort(profile=gate.JOINT_PROFILE)
        fixture.owner = fixture.read('cohort_attestation.json')
        fixture.index['plan_sha256'] = fixture.owner['plan_sha256']
        return fixture

    def test_sealed_replay_and_subgroup_risk(self):
        fixture = self.build_archive()
        report = fixture.score()
        self.assertEqual(report['status'],'observed_cohort_meets_criteria',
                         (report['missing'],report['failed_observed_endpoints']))
        self.assertEqual(report['control_matching']['summary']['max_matched_ticks'],2)
        risk = report['matched_risk']
        self.assertEqual(risk['matched_q0']['all']['known_phase_ticks'],2)
        self.assertEqual(risk['shared_operations']['max_disjoint_triples'],1)
        self.assertEqual(report['incident_transitions']['all']['combined']['confirmed'],3)
        bad = self.build_archive(damaged=True).score()
        self.assertEqual(bad['status'],'criteria_not_met')
        self.assertIn('q3:current_correct',bad['failed_observed_endpoints'])
