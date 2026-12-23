"""Falsification tests for the shared observer. No incident labels."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from . import external_gate, task_cohort as joint
from .evaluate import binding_fields
from .relation import PHASES
from .task_replay import WORK_INPUT
from .task_stream import Registration
from .test_task_lineage import KEY, SOURCES, find, flow, linked, sample


OTHER = (*KEY[:5], 'other')
ALL = list(PHASES)


def peer_call(key, tx='call-1-0'):
    return key[-1] + '-' + tx


def paired(phase, key=OTHER):
    batch = linked(flow.stream(phase, key=key))
    for source in ('client','service','returned','sink','audit'):
        for entry in find(batch,source)['items']:
            entry['id'] = peer_call(key,entry['id'])
    return batch


def peer_claim(src, *, key=OTHER, phase='q0', field='root'):
    event = next(e for e in paired(phase, key) if e['source_id']==src)
    body = event['body']
    body['complete'] = False
    item = body['items'][0]
    target = find(sample('q0'), 'dispatch' if field=='root' else src)['items'][0]
    item[field] = target[field]
    return event


def cut(cohort, tick, *groups, due=(KEY,)):
    batch = [(tick-1, json.dumps(event)) for group in groups for event in group]
    return cohort.cut(tick, due, joint.events(batch, SOURCES))


def roster():
    return [dict(binding_fields(key), origin_ns=0, period_ns=period, tick_count=count)
            for key,period,count in ((OTHER,20,1), (KEY,10,2))]


def archive(folder, records):
    def put(name, value):
        raw = json.dumps(value).encode()
        (folder/name).write_bytes(raw)
        return sha256(raw).hexdigest()
    index = {}
    for i, (ns,e) in enumerate(records):
        payload, name = f'o{i}',f'r{i}'
        key = joint.binding(e['body'], task_bound=True)
        ref, source = e['evidence_id'], e['source_id']
        receipt = dict(binding_fields(key), source_id=source, evidence_id=ref, available_ns=ns,
                       profile='Lab02-task-observation-receipt/1',observation_sha256=put(payload,e['body']))
        index[ref] = dict(file=name, source_id=source, sha256=put(name,receipt), observation_file=payload)
    return put('observations.json',dict(profile=WORK_INPUT, roster_sha256=put('roster.json',roster()),
                                        online_evidence=index, sources=SOURCES))


def token_claim(source, phase='q3', key=OTHER):
    event = next(e for e in paired(phase, key) if e['source_id'] == source)
    body = event['body']
    token = find(sample('q0'), 'owner')['operation_id']
    if source == 'queue':
        body['complete'] = False
        body['items'][0]['operation_id'] = token
    else:
        body['operation_id'] = token
    return event


class TokenTests(unittest.TestCase):
    def test_partial_claim_without_shared_root(self):
        for p, q, first in product(PHASES, PHASES, (False, True)):
            for source in ('owner', 'runtime', 'returned', 'queue'):
                if source == 'queue' and q not in ('q0', 'q3', 'q5'):
                    continue  # these queues are genuinely empty
                with self.subTest(p=p, q=q, source=source, first=first):
                    event = token_claim(source, q)
                    groups = [sample(p), [event]]
                    if first:
                        groups.reverse()
                    row, = cut(joint.Cohort([KEY, OTHER], SOURCES), 10, *groups)
                    self.assertEqual(row['conflicts'], ['shared_operation_token'])
                    self.assertIn(event['evidence_id'], row['evidence_ids'])
                    self.assertEqual(row['phases'], ALL)
                    self.assertIsNone(row['valid_until_ns'])
                    self.assertFalse(row['automatic_defender_action_authorized'])

    def test_token_scope_and_next_version(self):
        for i in range(4):
            key = list(OTHER)
            key[i] += '-other'
            peer = token_claim('queue', key=tuple(key))
            observer = joint.Cohort([KEY, tuple(key)], SOURCES)
            old, = cut(observer, 10, sample('q5'))
            row, = cut(observer, 11, [peer])
            self.assertEqual(old['phases'], ['q5'])
            self.assertNotIn(peer['evidence_id'], old['evidence_ids'])
            self.assertEqual(row['phases'], ALL if i == 3 else ['q5'])
            self.assertEqual(cut(observer, 12)[0]['phases'], row['phases'])
            self.assertEqual(cut(observer, 20, sample('q2', 2))[0]['phases'], ['q2'])

    def test_joint_archive_and_live_ignore_future_owner(self):
        for ns in (9, 10, 11, 20):
            rows = [(9, e) for e in sample('q3')] + [(ns, token_claim('queue'))]
            clock = SimpleNamespace(domain=KEY[4], now_ns=lambda: 32)
            stream = Registration(clock)
            stream.pending.extend((n, json.dumps(e)) for n, e in rows)
            live = list(joint.live(roster(), SOURCES, stream))
            with TemporaryDirectory() as d:
                pin = archive(Path(d), list(reversed(rows)))
                replay = list(joint.replay(Path(d), pin))
                self.assertEqual([dict(r, issued_ns=None) for r in live], replay)
                self.assertEqual([r['phases'] for r in replay if r['task_id'] == KEY[5]],
                                 [ALL if ns < t else ['q3'] for t in (10, 20)])


class CohortTests(unittest.TestCase):
    def test_reused_call_under_distinct_jobs_and_different_orders(self):
        keys = [KEY,OTHER]
        for phase, reverse in product(('q3','q5'),(False,True)):
            a = sample(phase)
            b = linked(flow.stream(phase, key=OTHER, context=flow.ORDINARY))
            groups = (b,a) if reverse else (a,b)
            rows = cut(joint.Cohort(keys,SOURCES),10,*groups,due=keys)
            self.assertEqual([r['conflicts'] for r in rows],[['shared_service_call']]*2)
            for row in rows:
                self.assertEqual(row['phases'],ALL)
                self.assertIsNone(row['valid_until_ns'])
                self.assertFalse(row['automatic_defender_action_authorized'])

    def test_any_partial_service_claim_vetoes_only_current_owner(self):
        for p,src,slot in product(PHASES,('client','service','returned','sink','audit'),range(4)):
            with self.subTest(phase=p,source=src,slot=slot):
                key = list(OTHER)
                key[slot] += '-new'
                key = tuple(key)
                b = linked(flow.stream('q3',key=key))
                event = next(e for e in b if e['source_id']==src)
                event['body']['complete'] = False
                observer = joint.Cohort([KEY,key],SOURCES)
                original, = cut(observer,10,sample(p))
                later, = cut(observer,11,[event])
                self.assertEqual(original['phases'],[p])
                self.assertNotIn(event['evidence_id'],original['evidence_ids'])
                self.assertEqual(later['phases'],ALL if slot==3 else [p])
                if slot==3:
                    self.assertIn(event['evidence_id'],later['evidence_ids'])
                    self.assertEqual(later['conflicts'],['shared_service_call'])
                self.assertEqual(cut(observer,12)[0]['phases'],later['phases'])
                self.assertEqual(cut(observer,20,sample(p,2))[0]['phases'],[p])

    def test_reassigned_audit_at_tick_in_live_and_archived_streams(self):
        for ns in (9,10,11,20):
            event = next(e for e in linked(flow.stream('q5',key=OTHER)) if e['source_id']=='audit')
            records = [(9,e) for e in sample('q5')]+[(ns,event)]
            registration = Registration(SimpleNamespace(domain=KEY[4],now_ns=lambda:32))
            registration.pending.extend((n,json.dumps(e)) for n,e in records)
            live = list(joint.live(roster(),SOURCES,registration))
            with TemporaryDirectory() as d:
                folder = Path(d)
                pin = archive(folder,list(reversed(records)))
                replay = list(joint.replay(folder,pin))
                self.assertEqual([dict(r,issued_ns=None) for r in live],replay)
                self.assertEqual([r['phases'] for r in replay if r['task_id']==KEY[5]],
                                 [ALL if ns<t else ['q5'] for t in (10,20)])
                index = json.loads((folder/'observations.json').read_bytes())['online_evidence']
                entries = {ref:dict(json.loads((folder/e['file']).read_bytes()),
                                    observation_file=e['observation_file'])
                           for ref,e in index.items()}
                self.assertIsNone(external_gate.invocation_conflict(folder,SOURCES,entries,check_ledgers=True))
                self.assertEqual(external_gate.invocation_conflict(folder,SOURCES,entries,check_calls=True),
                                 'ambiguous_service_call')

    def test_sealed_archive_and_joint_cut_agree_on_instance_scope(self):
        with TemporaryDirectory() as d:
            folder = Path(d)
            for phase,(src,field),reverse in product(PHASES,(('dispatch','job'),('process','process')),
                                                     (False,True)):
                with self.subTest(phase=phase,source=src,reverse=reverse):
                    peer = peer_claim(src,field=field)
                    records = [(9,e) for e in sample(phase)+[peer]]
                    if reverse:
                        records.reverse()
                    pin = archive(folder, records)
                    index = json.loads((folder/'observations.json').read_bytes())['online_evidence']
                    entries = {ref:dict(json.loads((folder/e['file']).read_bytes()),
                                        observation_file=e['observation_file'])
                               for ref,e in index.items()}
                    for check in (True,False):
                        veto = external_gate.invocation_conflict(folder,SOURCES,entries,check_ledgers=check)
                        self.assertEqual(veto,'ambiguous_invocation_instance')
                    self.assertEqual(next(joint.replay(folder,pin))['conflicts'],['shared_execution_instance'])
                    del entries[peer['evidence_id']]
                    self.assertIsNone(external_gate.invocation_conflict(folder,SOURCES,entries))

    def test_partial_foreign_edge_vetoes_every_singleton(self):
        for p,src,first in product(PHASES,('dispatch','process'),(False,True)):
            with self.subTest(p=p,src=src,first=first):
                foreign = peer_claim(src)
                groups = [sample(p), [foreign]]
                if first:
                    groups.reverse()
                row, = cut(joint.Cohort([KEY, OTHER], SOURCES), 10, *groups)
                self.assertEqual(row['phases'], ALL)
                self.assertEqual(row['conflicts'], ['shared_execution_root'])
                self.assertIn(foreign['evidence_id'], row['evidence_ids'])
                self.assertIsNone(row['valid_until_ns'])
                self.assertFalse(row['automatic_defender_action_authorized'])

    def test_both_owners_and_unrelated_peer(self):
        third = (*KEY[:5], 'third')
        for src,field in [('dispatch','job'),('process','process')]:
            b = paired('q0')
            find(b,src)['items'][0][field] = find(sample('q5'),src)['items'][0][field]
            keys = [KEY,OTHER,third]
            rows = cut(joint.Cohort(keys,SOURCES),10,sample('q5'),b,paired('q3',third),due=keys)
            self.assertEqual([r['phases'] for r in rows],[ALL,ALL,['q3']])
            self.assertEqual([r['conflicts'] for r in rows],[['shared_execution_instance']]*2+[[]])

    def test_local_identifier_namespace(self):
        for i in range(4):
            key = list(OTHER)
            key[i] += '-new'
            observer = joint.Cohort([KEY,tuple(key)],SOURCES)
            row, = cut(observer,10,sample('q3'),[peer_claim('process',key=tuple(key),field='process')])
            self.assertEqual(row['phases'], ALL if i==3 else ['q3'])

    def test_ledger_veto_never_positive_evidence(self):
        for p in PHASES:
            regular = p=='q0'
            src = 'anchors' if regular else 'orders'
            other = peer_claim(src,phase='q3' if regular else 'q0')
            cohort = joint.Cohort([KEY, OTHER], SOURCES)
            row, = cut(cohort,10,sample(p),[other])
            self.assertEqual(row['conflicts'],['contradictory_ledger'])
            self.assertEqual(row['phases'], ALL)
            self.assertIn(other['evidence_id'],row['evidence_ids'])
        same = peer_claim('orders')
        for known in (True,False):
            a = sample('q0')
            if not known:
                find(a,'orders')['items'] = []
            row, = cut(joint.Cohort([KEY, OTHER],SOURCES),10,a,[same])
            self.assertEqual(row['phases'], ['q0'] if known else ['q0','q3'])

    def test_no_backdating_or_repair_by_silence(self):
        observer = joint.Cohort([KEY, OTHER], SOURCES)
        old, = cut(observer,10,sample('q5'))
        later, = cut(observer,11,[peer_claim('dispatch')])
        self.assertEqual(later['phases'], ALL)
        self.assertEqual(cut(observer,12)[0]['phases'], ALL)
        self.assertEqual(old['phases'],['q5'])
        self.assertNotIn(peer_claim('dispatch')['evidence_id'], old['evidence_ids'])
        self.assertEqual(cut(observer,20,sample('q2',2))[0]['phases'],['q2'])

    def test_equal_tick_live_and_archived(self):
        for ns in (9,10,11,20):
            rows = [(9,e) for e in sample('q5')]+[(ns,peer_claim('process'))]
            clock = SimpleNamespace(domain=KEY[4],now_ns=lambda:32)
            stream = Registration(clock)
            stream.pending.extend((n,json.dumps(e)) for n,e in rows)
            live = list(joint.live(roster(),SOURCES,stream))
            self.assertEqual([r['issued_ns'] for r in live],[32]*3)
            with TemporaryDirectory() as d:
                pin = archive(Path(d),list(reversed(rows)))
                replay = list(joint.replay(d,pin))
                self.assertEqual([dict(r,issued_ns=None) for r in live],replay)
                self.assertEqual([r['phases'] for r in replay if r['task_id']==KEY[5]],
                                 [ALL if ns<t else ['q5'] for t in (10,20)])

    def test_integrity_failure_and_mixed_clocks(self):
        with self.assertRaises(ValueError):
            joint.Cohort([KEY,(*OTHER[:4],'other-clock','other')], SOURCES)
        a = sample('q1')
        foreign = peer_claim('dispatch')
        foreign['evidence_id'] = a[0]['evidence_id']
        observer = joint.Cohort([KEY, OTHER], SOURCES)
        self.assertEqual(cut(observer,10,a,[foreign])[0]['reason'],'invalid_registration')
        self.assertEqual(cut(observer,11)[0]['phases'],ALL)
        observer = joint.Cohort([KEY, OTHER], SOURCES)
        self.assertEqual(observer.cut(10,[KEY],[],error='overflow')[0]['phases'],ALL)
        self.assertEqual(cut(observer,12,sample('q0'))[0]['reason'],'registration_unavailable')

    def test_unrelated_peers_keep_all_phase_pairs(self):
        for p,q in product(PHASES,repeat=2):
            keys = [KEY,OTHER]
            rows = cut(joint.Cohort(keys,SOURCES),10,sample(p),paired(q),due=keys)
            self.assertEqual([r['phases'] for r in rows],[[p],[q]])
