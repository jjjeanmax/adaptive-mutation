"""Falsification cases for the delegated-order profile, all synthetic."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from . import task_delegation as d
from .evaluate import binding_fields
from .task_stream import Registration
from .test_task_cohort import ALL, OTHER, archive, cut, roster
from .test_task_lineage import KEY, SOURCES, find, flow, linked, sample


POLICY = d.Policy('acl', 'inventory', 15)


def evidence(action='lookup', key=KEY):
    task = key[-1]
    ref = dict(binding_fields(key), owner='asset-owner', generation='volume-1',
               principal='user', root=task+'-1-invocation', ticket='ticket', endpoint='store',
               operation_id='op-'+task+'-1', operation_version=1, leaf='single', asof_ns=7)
    obj = 'object' if action == 'retain' else None
    parent = dict(id='team', issuer='asset-owner', holder='group', start_ns=0, end_ns=40,
                  parent=None, uses=['lookup','retain','access','channel','items'], object_id='object')
    child = dict(id='single', issuer='group', holder='user', start_ns=0,
                 end_ns=32, parent='team', uses=[action], object_id=obj)
    return [dict(evidence_id=task+'-grant', source_id='acl',
                 body=dict(ref, kind=d.GRANT, chain=[parent,child])),
            dict(evidence_id=task+'-use', source_id='inventory',
                 body=dict(ref, kind=d.USE, tx='call-1-0', process=task+'-1-process',
                           client='rim' if action == 'items' else 'inside', observed_ns=4))]


def controller():
    return d.DelegatedCohort([KEY, OTHER], SOURCES, POLICY)


def apply(obs, controls, tick=10, guard=None):
    guard = guard or controller()
    batch = [(tick-1, json.dumps(x)) for x in obs + controls]
    result, = guard.cut(tick,[KEY],guard.events(batch))
    return result


class Delegation(unittest.TestCase):
    def uncertain(self, row, reason):
        self.assertEqual(row['observer_profile'], d.PROFILE)
        self.assertEqual(row['phases'], ALL)
        self.assertEqual(row['reason'], reason)
        self.assertIsNone(row['valid_until_ns'])
        self.assertFalse(row['automatic_defender_action_authorized'])

    def test_same_read_different_destination(self):
        for action, code in [('lookup','q3'), ('retain','q5')]:
            obs = sample('q0')
            for src in ('audit','sink'):
                find(obs, src)['items'] = find(sample(code),src)['items']
            base, = cut(d.joint.Cohort([KEY],SOURCES),10,obs)
            self.assertEqual(base['phases'], ['q0'])
            self.assertEqual(apply(obs, evidence(action))['phases'], ['q0'])
            wrong = 'lookup' if code == 'q5' else 'retain'
            self.uncertain(apply(obs,evidence(wrong)), 'outside_delegation')
            self.assertEqual(apply(sample(code),evidence(action))['phases'], [code])

    def test_all_mechanisms_and_confirmed_incident(self):
        for p,a in zip(ALL, ('lookup','items','access','lookup','channel','retain')):
            obs = linked(flow.stream(p,1,context=flow.ORDINARY,key=KEY))
            with self.subTest(p=p):
                self.assertEqual(apply(sample(p),evidence(a))['phases'], [p])
                row = apply(obs,evidence(a))
                self.assertEqual(row['phases'], ['q0'])
                self.assertEqual(row['valid_until_ns'],22)
                self.assertFalse(row['automatic_defender_action_authorized'])
                self.uncertain(apply(obs,[]),'missing_delegation_evidence')
                self.uncertain(apply(obs,evidence(a)[:1]),'missing_delegation_evidence')

    def test_cannot_create_purpose(self):
        obs = sample('q0')
        find(obs,'orders')['items'] = []
        self.assertEqual(apply(obs,evidence())['phases'],['q0','q3'])

    def test_wrong_binding(self):
        for name in ('root','principal','ticket','endpoint','generation','owner','leaf','tx','process','client'):
            with self.subTest(name=name):
                c = evidence()
                c[1]['body'][name] = 'other'
                reason = ('conflicting_delegation' if name in ('owner', 'endpoint')
                          else 'unmatched_resource_use')
                self.uncertain(apply(sample('q0'),c), reason)
        for field in ('root','ticket','endpoint'):
            c = evidence()
            for e in c:
                e['body'][field] = 'other'
            self.uncertain(apply(sample('q0'),c), 'unmatched_resource_use')
        for key in ('operation_id','operation_version'):
            c = evidence()
            for e in c:
                e['body'][key] = 2 if key.endswith('version') else 'other'
            self.uncertain(apply(sample('q0'),c),'missing_delegation_evidence')

    def test_immutable_authorization(self):
        for i,k,v in [(0,'uses',['retain']), (0,'end_ns',29), (1,'issuer','other'),
                      (1,'parent','other'), (1,'holder','asset-owner'), (1,'start_ns',1)]:
            c = evidence()
            c[0]['body']['chain'][i][k] = v
            self.uncertain(apply(sample('q0'),c),'outside_delegation')
        obs = linked(flow.stream('q5',1,context=flow.ORDINARY,key=KEY))
        for indexes in [[1],[0,1]]:
            c = evidence('retain')
            for i in indexes:
                c[0]['body']['chain'][i]['object_id'] = 'another-object'
            self.uncertain(apply(obs,c),'outside_delegation')

    def test_single_use_and_conflicting_refresh(self):
        for before in (False,True):
            other = evidence(key=OTHER)[:1]
            c = other+evidence() if before else evidence()+other
            self.uncertain(apply(sample('q0'),c),'conflicting_delegation')
        for i in (0,1):
            c = evidence()
            alt = deepcopy(c[i])
            alt['body'].update(asof_ns=6, principal='other')
            alt['evidence_id'] = 'other-ref'
            self.uncertain(apply(sample('q0'),c+[alt]),'conflicting_delegation')

    def test_revoke_and_late_snapshot(self):
        for src,kind,name in [('acl','revoke','team'),('acl','revoke','single'),
                              ('inventory','retire','volume-1')]:
            g = controller()
            self.assertEqual(apply(sample('q0'),evidence(),guard=g)['phases'], ['q0'])
            revoke = dict(source_id=src,evidence_id='withdrawal',
                          body=dict(binding_fields(OTHER),kind=kind,id=name,asof_ns=10))
            self.uncertain(apply([], [revoke],11,g),'withdrawn_delegation')
            late = evidence()
            for e in late:
                e['evidence_id'] += '-late'
            self.uncertain(apply([],late,12,g),'withdrawn_delegation')

    def test_validity(self):
        c = evidence()
        c[1]['body']['observed_ns'] = 6
        self.uncertain(apply(sample('q0'),c),'outdated_delegation')
        for i in (0,1):
            c = evidence()
            c[i]['body']['asof_ns'] = 6
            self.uncertain(apply(sample('q0'),c),'outdated_delegation')
        c = evidence()
        c[0]['body']['chain'][1]['end_ns'] = 10
        self.uncertain(apply(sample('q0'),c),'outdated_delegation')
        g = controller()
        apply(sample('q0'),evidence(),guard=g)
        self.uncertain(apply([],[],22,g),'outdated_delegation')

    def test_reject_label_duplicate_and_source_alias(self):
        for source in ('Orders', 'INVENTORY'):
            with self.assertRaises(ValueError):
                d.DelegatedCohort([KEY],SOURCES,d.Policy(source,'inventory',15))
        for k,v in [('phase','q0'), ('asof_ns',10), ('operation_version',True)]:
            c = evidence()
            c[0]['body'][k] = v
            self.uncertain(apply(sample('q0'),c),'invalid_registration')
        self.uncertain(apply(sample('q0'),evidence()*2),'invalid_registration')
        c = evidence()
        c[1]['source_id'] = 'acl'
        self.uncertain(apply(sample('q0'),c),'invalid_registration')

    def test_replay_live_strict_prefix(self):
        rows = [(9,e) for e in sample('q0')]
        a, b = evidence()
        controls = [(9,a),(10,b)]
        pipe = Registration(SimpleNamespace(domain=KEY[4],now_ns=lambda:34))
        pipe.pending.extend((n,json.dumps(e)) for n,e in rows+controls)
        live = list(d.live(roster(), SOURCES, pipe, POLICY))
        self.assertEqual([x['phases'] for x in live if x['task_id']==KEY[-1]], [ALL,['q0']])
        self.assertTrue(all(x['issued_ns']==34 for x in live))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pin = archive(root,rows)
            doc = dict(profile=d.PROFILE, archive_sha256=pin,
                       receipts=[dict(available_ns=n,event=e) for n,e in reversed(controls)])
            raw = json.dumps(doc).encode()
            (root/'delegation.json').write_bytes(raw)
            replay = list(d.replay(root,pin,sha256(raw).hexdigest(),POLICY))
            self.assertEqual([dict(x,issued_ns=None) for x in live],replay)
            with self.assertRaises(ValueError):
                list(d.replay(root,pin,'0'*64,POLICY))
