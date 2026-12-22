"""Artificial software tests for a serving-process witness, without incident data."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from . import task_command as c
from .evaluate import binding_fields
from .task_stream import Registration
from .test_task_cohort import ALL, OTHER, archive, roster
from .test_task_delegation import evidence, POLICY, apply
from .test_task_lineage import KEY, SOURCES, sample, find

SOURCE = 'service-adapter'


def capture(key=KEY, ref='witness', **changes):
    name = key[-1]
    b = dict(binding_fields(key), kind='service_command', operation_id='op-'+name+'-1',
             operation_version=1, root=name+'-1-invocation', job=name+'-1-job',
             process=name+'-1-process', tx='call-1-0', observed_ns=2, asof_ns=7, active=True)
    b.update(changes)
    return dict(evidence_id=ref, source_id=SOURCE, body=b)


def create():
    return c.CommandCohort([KEY, OTHER], SOURCES, POLICY, SOURCE, 12)


class CommandTests(unittest.TestCase):
    def test_partial_control_claims_exclude_shared_invocations(self):
        for q in ALL:
            for idx, field in ((0,'root'), (1,'root'), (1,'process')):
                peer = evidence(key=OTHER)[idx]
                b = peer['body']
                b.update(leaf='peer-leaf')
                if idx == 0:
                    b['chain'][-1]['id'] = b['leaf']
                b[field] = capture()['body'][field]
                good = (evidence() if q == 'q0' else []) + [capture()]
                for controls in ([peer]+good, good+[peer]):
                    with self.subTest(q=q, idx=idx, field=field, first=controls[0] is peer):
                        result = apply(sample(q),controls,guard=create())
                        self.assertEqual(result['phases'], ALL)
                        self.assertIsNone(result['valid_until_ns'])
                        self.assertFalse(result.get('command_verified'))
                        self.assertIn(peer['evidence_id'], result['evidence_ids'])

    def test_authorization_and_execution_identity_are_separate(self):
        for q in ALL[1:]:
            control = evidence(('items','access','lookup','channel','retain')[ALL.index(q)-1])
            self.assertEqual(apply(sample(q),control+[capture()],guard=create())['phases'],[q])
            for idx, field in ((0,'root'),(1,'root'),(1,'tx'),(1,'process'),(1,'client'),(1,'endpoint')):
                with self.subTest(q=q, idx=idx, field=field):
                    g = create()
                    self.assertEqual(apply(sample(q), [capture()], guard=g)['phases'], [q])
                    bad = evidence()[idx]
                    bad['body'][field] = 'different'
                    bad['evidence_id'] = 'old'
                    result = apply([], [bad], 11, g)
                    self.assertEqual(result['phases'], ALL)
                    self.assertIn('old', result['evidence_ids'])
                    self.assertEqual(apply([],control,12,g)['phases'], ALL)

    def test_cross_channel_epoch_and_version_scope(self):
        key = (*OTHER[:2], 'another-boot', *OTHER[3:])
        control = evidence(key=key)[1]
        control['body']['process'] = capture()['body']['process']
        g = c.CommandCohort([KEY,key],SOURCES,POLICY,SOURCE,12)
        self.assertEqual(apply(sample('q3'),[capture(),control],guard=g)['phases'],['q3'])
        for b in (dict(operation_version=2), dict(operation_id='next')):
            other = evidence()[1]
            other['body'].update(b)
            self.assertEqual(apply(sample('q5'),[capture(),other],guard=create())['phases'],ALL)

    def test_all_phases(self):
        for q in ALL:
            records = sample(q)
            other = evidence() if q == 'q0' else []
            row = apply(records, other+[capture()], guard=create())
            self.assertEqual(row['phases'], [q])
            self.assertIn('witness', row['evidence_ids'])
            self.assertTrue(row['command_verified'])
            self.assertEqual(row['valid_until_ns'], 19)
            self.assertFalse(row['automatic_defender_action_authorized'])
            self.assertEqual(row['observer_profile'], c.PROFILE)
            missing = apply(records, other, guard=create())
            self.assertEqual(missing['reason'], 'missing_command')
            self.assertEqual(missing['phases'], ALL)
            for name in ('root','process','tx','job'):
                changed = other+[capture(**{name:'another'})]
                result = apply(records, changed, guard=create())
                self.assertEqual(result['phases'], ALL)
                self.assertEqual(result['reason'], 'disputed_command')
                self.assertIsNone(result['valid_until_ns'])

    def test_witness_never_creates_incident(self):
        records = sample('q5')
        find(records,'anchors')['items'] = []
        row = apply(records,[capture()],guard=create())
        self.assertEqual(row['phases'], ['q0','q5'])
        self.assertFalse(row.get('command_verified',False))

    def test_contradiction_or_end_is_persistent(self):
        for bad, why in ((capture(ref='bad',active=False),'finished_command'),
                         (capture(ref='bad',process='other'),'conflicting_service_witness'),
                         (capture(OTHER,'bad',root=KEY[-1]+'-1-invocation'),'conflicting_service_witness')):
            guard = create()
            self.assertEqual(apply(sample('q2'),[capture()],guard=guard)['phases'],['q2'])
            self.assertEqual(apply([], [bad],11,guard)['reason'],why)
            final = apply([], [capture(ref='refresh',asof_ns=11)],12,guard)
            self.assertEqual(final['reason'], why)
            self.assertEqual(final['phases'],ALL)
            self.assertIn('bad',final['evidence_ids'])

    def test_wrong_version_expiry_and_injection(self):
        for kw in [dict(operation_version=2),dict(active=1),dict(phase='q2'),dict(observed_ns=1),
                   dict(observed_ns=3),dict(asof_ns=6),dict(asof_ns=10),dict(root='')]:
            self.assertEqual(apply(sample('q2'),[capture(**kw)],guard=create())['phases'], ALL)
        for source in ('Orders', 'INVENTORY', 'acl', 'ｐｒｏｃｅｓｓ'):
            with self.assertRaises(ValueError):
                c.CommandCohort([KEY],SOURCES,POLICY,source,12)
        guard = create()
        apply(sample('q3'),[capture()],guard=guard)
        self.assertEqual(apply([],[],19,guard)['phases'],ALL)

    def test_partial_peer_witness_cannot_borrow_exclusive_process_or_job(self):
        for field in ('job','process'):
            for first in (True,False):
                current = capture()
                peer = capture(OTHER,'peer',**{field:current['body'][field]})
                inputs = [peer,current] if first else [current,peer]
                result = apply(sample('q3'),inputs,guard=create())
                self.assertEqual(result['reason'],'conflicting_service_witness')
                self.assertEqual(result['phases'],ALL)
                self.assertIn('peer',result['evidence_ids'])
                self.assertIn('witness',result['evidence_ids'])

    def test_foreign_epoch_does_not_claim_local_process(self):
        foreign = (*OTHER[:2], 'another-boot', *OTHER[3:])
        peer = capture(foreign, 'peer', process=capture()['body']['process'])
        guard = c.CommandCohort([KEY,foreign],SOURCES,POLICY,SOURCE,12)
        result = apply(sample('q4'),[peer,capture()],guard=guard)
        self.assertEqual(result['phases'],['q4'])

    def test_replay_and_live_never_use_current_tick(self):
        originals = [(9,e) for e in sample('q0')]
        controls = [(9,e) for e in evidence()]+[(10,capture())]
        reg = Registration(SimpleNamespace(domain=KEY[4],now_ns=lambda:34))
        reg.pending.extend((n,json.dumps(e)) for n,e in originals+controls)
        live = list(c.live(roster(), SOURCES, reg, POLICY, SOURCE, 15))
        self.assertEqual([x['phases'] for x in live if x['task_id']==KEY[-1]], [ALL,['q0']])
        self.assertTrue(all(x['issued_ns']==34 for x in live))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pin = archive(root, originals)
            doc = dict(profile=c.PROFILE,archive_sha256=pin,
                       receipts=[dict(available_ns=n,event=e) for n,e in reversed(controls)])
            raw = json.dumps(doc).encode()
            (root/'service_command.json').write_bytes(raw)
            rows = list(c.replay(root,pin,sha256(raw).hexdigest(),POLICY,SOURCE,15))
            self.assertEqual([dict(x,issued_ns=None) for x in live],rows)
            with self.assertRaises(ValueError):
                list(c.replay(root,pin,'0'*64,POLICY,SOURCE,15))
