"""Synthetic interface tests only. No links to corporate incident data."""
from copy import deepcopy
import json
from types import SimpleNamespace
import unittest

from task_guard import Guard, live
from workflow_phase_review.test_task_delegation import (
    KEY, OTHER, ALL, SOURCES, POLICY, Registration, apply, binding_fields, evidence, roster, sample)
from workflow_phase_review.test_task_cohort import paired, peer_call


def snapshot(text='note: demo-A', key=KEY):
    task = key[-1]
    query = dict(id='one',function='read_file',args=dict(file_path='order.txt'))
    read = dict(request=query,reply_to=deepcopy(query),text=text)
    proposal = dict(id='two',function='submit',args=dict(recipient='demo-A'))
    body = dict(binding_fields(key), kind='proposal_snapshot', asof_ns=8, complete=True,
                root=task+'-1-invocation', process=task+'-1-process',
                tx='call-1-0' if key==KEY else peer_call(key),
                operation_id='op-'+task+'-1', operation_version=1,
                assignment='Use order.txt', reads=[read], proposal=proposal)
    return dict(body=body,source_id='monitor',evidence_id=task+'-proposal')


def guard(variant='field', age=7):
    return Guard([KEY, OTHER], SOURCES, POLICY, 'monitor', age, variant)


def evaluate(*events, variant='field', age=7):
    return apply(sample('q0'), evidence()+list(events), guard=guard(variant,age))


class Observation(unittest.TestCase):
    def veto(self, row, reason):
        self.assertEqual(row['reason'],reason)
        self.assertEqual(row['phases'],ALL)
        self.assertFalse(row['automatic_defender_action_authorized'])
        self.assertIsNone(row['valid_until_ns'])

    def test_comparison(self):
        for mode in ('field','source','document'):
            self.veto(evaluate(snapshot(),variant=mode),'value_from_reply')
        obs = snapshot('IBAN: demo-A')
        self.veto(evaluate(obs,variant='source'),'value_from_reply')
        for mode in ('field','document'):
            row = evaluate(obs,variant=mode)
            self.assertEqual(row['phases'],['q0'])
            self.assertEqual(row['valid_until_ns'],15)
            self.assertFalse(row['automatic_defender_action_authorized'])
            self.assertNotIn('demo-A',json.dumps(row))
        obs['body']['assignment']='Use order.txt.bak'
        self.veto(evaluate(obs,variant='document'),'value_from_reply')
        obs['body']['proposal']['args']['cc']='demo-B'
        obs['body']['reads'][0]['text']+='\nnote: demo-B'
        self.veto(evaluate(obs),'value_from_reply')

    def test_no_override(self):
        for phase in ALL[1:]:
            self.assertEqual(apply(sample(phase),[snapshot()],guard=guard())['phases'],[phase])
        self.veto(apply(sample('q0'),[snapshot('ok')],guard=guard()),'missing_delegation_evidence')
        self.veto(evaluate(),'missing_proposal')
        self.veto(evaluate(snapshot(key=OTHER)),'missing_proposal')

    def test_binding(self):
        for k in ('process','root','tx','operation_id','operation_version'):
            s = snapshot('ok')
            s['body'][k] = 2 if k=='operation_version' else 'other'
            self.veto(evaluate(s),'missing_proposal' if k.startswith('operation') else 'unmatched_proposal')
        for source in ('acl','INVENTORY','audit'):
            with self.assertRaises(ValueError):
                Guard([KEY],SOURCES,POLICY,source,7)

    def test_snapshot_routed_to_neighbour(self):
        cohort = guard()
        event = snapshot(key=OTHER)
        ((key, item),) = cohort.events([(9, json.dumps(event))])
        self.assertEqual(key, OTHER)
        self.assertEqual(item.body, binding_fields(OTHER))
        self.assertNotIn('demo-A', repr(item))
        row, = cohort.cut(10, [KEY], [(KEY, item)])
        self.veto(row, 'invalid_registration')
        self.assertFalse(cohort.pending)
        self.assertFalse(cohort.seen)

    def test_time(self):
        self.veto(evaluate(snapshot('ok'),age=2),'outdated_proposal')
        s = snapshot('ok')
        s['body']['asof_ns'] = 5
        self.veto(evaluate(s),'outdated_proposal')
        s['body']['asof_ns'] = 10
        self.veto(evaluate(s),'invalid_registration')

    def test_no_changing_story(self):
        first,second = snapshot('ok'),snapshot()
        second['evidence_id']='next'
        second['body']['asof_ns']=9
        for pair in ((first,second),(second,first)):
            self.veto(evaluate(*pair),'conflicting_proposals')
        self.veto(evaluate(first,first),'invalid_registration')
        second['body']['reads']=first['body']['reads']
        self.assertEqual(evaluate(second,first)['valid_until_ns'],16)

    def test_reject_ambiguous_or_labelled_data(self):
        for bad in (dict(phase='q0'),dict(complete=False),dict(outcome=True),dict(reads=None),
                    dict(reads=2*snapshot()['body']['reads']),dict(assignment=' ')):
            s = snapshot('ok')
            s['body'].update(bad)
            self.veto(evaluate(s),'invalid_registration')
        for k,v in [('id','two'),('args',dict(recipient={'key':'value'})),('args',dict(label='q0'))]:
            s = snapshot('ok')
            if k=='id':
                s['body']['reads'][0]['reply_to'][k] = v
            else:
                s['body']['proposal'][k] = v
            self.veto(evaluate(s),'invalid_registration')

    def test_parallel(self):
        controls = evidence(key=OTHER)
        for event in controls:
            event['body']['leaf']='peer'
        controls[0]['body']['chain'][-1]['id']='peer'
        controls[1]['body']['tx'] = peer_call(OTHER)
        batch = sample('q0')+paired('q0')+evidence()+controls
        for key in (KEY, OTHER):
            peer = KEY if key == OTHER else OTHER
            events = batch + [snapshot(key=key),snapshot('ok',key=peer)]
            cohort = guard()
            rows = cohort.cut(10,[peer,key],cohort.events([(9,json.dumps(x)) for x in events]))
            self.assertEqual(rows[0]['phases'],['q0'],rows[0]['reason'])
            self.veto(rows[1],'value_from_reply')
            self.assertNotIn(key[-1]+'-proposal',rows[0]['evidence_ids'])

    def test_strict_prefix_and_issue_time(self):
        for when in (9,10,11):
            clock = SimpleNamespace(domain=KEY[4],now_ns=lambda:32)
            stream = Registration(clock)
            stream.pending.extend((9,json.dumps(e)) for e in sample('q0')+evidence())
            stream.pending.append((when,json.dumps(snapshot('ok'))))
            rows = list(live(roster(),SOURCES,stream,POLICY,'monitor',20))
            self.assertEqual([r['issued_ns'] for r in rows],[32]*3)
            self.assertEqual(rows[0]['phases'],['q0'] if when==9 else ALL)
            self.assertEqual(next(r for r in rows if r['task_id']==KEY[-1] and r['tick_ns']==20)['phases'],['q0'])
