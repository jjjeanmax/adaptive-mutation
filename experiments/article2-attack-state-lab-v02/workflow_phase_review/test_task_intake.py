"""Software checks only. Context and service fixtures are deliberately crossed."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from . import task_intake as ti
from .evaluate import binding_fields
from .test_task_cohort import OTHER, archive
from .test_task_lineage import KEY, SOURCES, find, flow, linked, sample, ORDINARY, PHASES

POLICY = ti.Policy('requester', 'receiver', 100)
ACTIONS = ['items','access','lookup','channel','retain']


def pair(q='q3', agrees=True, key=KEY):
    service = linked(flow.stream(q, key=key))
    call = find(service,'client')['items'][0]
    sender = find(service,'dispatch')['items'][0]
    process = find(service,'process')['items'][0]
    common = dict(binding_fields(key), operation_id='op-'+key[-1]+'-1', operation_version=1,
                  root=sender['root'], job=sender['job'], process=process['process'],
                  tx=call['id'], client=call['src'], endpoint=call['dst'])
    original = dict(common, kind=ti.REQUEST, action=ACTIONS[PHASES.index(q)-1],
                    ticket='ticket', end_ns=21, target='object' if agrees else 'other', asof_ns=0)
    receiver = dict(common, kind=ti.DESTINATION, target='object', asof_ns=8)
    return [(at, dict(source_id=source, evidence_id=key[-1]+source,body=b))
            for at,source,b in ((0,'requester',original),(9,'receiver',receiver))]


def apply(series, controls, tick=10, guard=None):
    if guard is None:
        guard = ti.Intake([KEY],SOURCES,POLICY)
    batch = [(at,json.dumps(e)) for at,e in sorted(controls+[(9,e) for e in series],key=lambda x:x[0])]
    return guard.cut(tick,[KEY],guard.events(batch))[0]


class OriginalScope(unittest.TestCase):
    def test_inverting_both_ledgers_at_fixed_use(self):
        for q in PHASES[1:]:
            regular = linked(flow.stream(q,context=ORDINARY))
            incident = sample(q)
            self.assertEqual([x['source_id'] for x,y in zip(regular,incident) if x!=y],['orders','anchors'])
            for agrees in (False,True):
                for batch,is_order in ((regular,True),(incident,False)):
                    row = apply(batch,pair(q,agrees))
                    self.assertFalse(row['automatic_defender_action_authorized'])
                    if agrees == is_order:
                        self.assertEqual(row['phases'],['q0' if is_order else q])
                        self.assertEqual(row['valid_until_ns'],21)
                    else:
                        self.assertEqual(row['phases'],['q0',q])
                        self.assertIsNone(row['valid_until_ns'])

    def test_missing_does_not_confer_benign_or_incident(self):
        for q in PHASES:
            p = 'q3' if q=='q0' else q
            for i in (0,1):
                row = apply(sample(q),[pair(p,q=='q0')[i]])
                self.assertEqual(row['phases'],['q0',p])
                self.assertIsNone(row['valid_until_ns'])

    def test_wrong_execution(self):
        for i in (0,1):
            for field in ('root','process','job','tx','operation_id','endpoint','client'):
                ctl = pair()
                ctl[i][1]['body'][field] = 'foreign'
                row = apply(sample('q0'), ctl)
                if field == 'operation_id':
                    # Two tokens now claim this same task version. Even the
                    # exclusions in the provisional pair cannot be attributed.
                    self.assertEqual(row['conflicts'], ['conflicting_operation_version'])
                    self.assertEqual(row['phases'], list(PHASES))
                else:
                    self.assertEqual(row['phases'], ['q0','q3'])

    def test_lookup_order_cannot_authorize_storage(self):
        regular = linked(flow.stream('q5',context=ORDINARY))
        self.assertEqual(apply(regular,pair('q3'))['phases'],['q0','q5'])
        ctl = pair('q5')
        for _,e in ctl:
            e['body']['target'] = 'another'
        self.assertEqual(apply(regular,ctl)['reason'],'unconfirmed_destination')

    def test_expiry_and_backfilled_approval(self):
        self.assertEqual(apply(sample('q0'),pair(),21)['reason'],'scope_outside_window')
        ctl = pair()
        ctl[0] = 1,ctl[0][1]
        self.assertEqual(apply(sample('q0'),ctl)['reason'],'scope_outside_window')
        ctl = pair()
        ctl[1][1]['body']['asof_ns'] = 6
        self.assertEqual(apply(sample('q0'),ctl)['reason'],'scope_outside_window')

    def test_duplicate_and_parallel_tickets(self):
        dup = deepcopy(pair()[0])
        dup[1]['evidence_id'] = 'another'
        self.assertEqual(apply(sample('q0'),pair()+[dup])['reason'],'duplicate_scope_record')
        g = ti.Intake([KEY,OTHER],SOURCES,POLICY)
        peer = pair(key=OTHER)
        for _, record in peer:
            record['body']['tx'] = 'another-call'  # only the ticket is shared
        self.assertEqual(apply(sample('q0'),pair()+peer,guard=g)['reason'],'shared_scope_identity')

    def test_invalid_source_and_hidden_labels(self):
        with self.assertRaises(ValueError):
            ti.Intake([KEY],SOURCES,ti.Policy(' ORDERS ','receiver',100))
        ctl = pair()
        ctl[0][1]['body']['phase'] = 'q0'
        self.assertEqual(apply(sample('q0'),ctl)['phases'],list(PHASES))

    def test_late_receiver_preserves_previous_answer(self):
        g = ti.Intake([KEY],SOURCES,POLICY)
        first = apply(sample('q0'),pair()[:1],guard=g)
        latest = apply([],[(10,pair()[1][1])],11,g)
        self.assertEqual(latest['phases'],['q0'])
        self.assertEqual(first['phases'],['q0','q3'])

    def test_replay_matches_live_prefix_and_fails_on_substitution(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            series = sample('q0')
            manifest = archive(root,[(9,e) for e in series])
            sidecar = dict(profile=ti.PROFILE, archive_sha256=manifest,
                           receipts=[dict(available_ns=t,event=e) for t,e in pair()])
            f = root/'intake.json'
            f.write_bytes(json.dumps(sidecar).encode())
            h = sha256(f.read_bytes()).hexdigest()
            first = next(ti.replay(root,manifest,h,POLICY))
            self.assertEqual(first,apply(series,pair()))
            f.write_bytes(b'{}')
            with self.assertRaises(ValueError):
                list(ti.replay(root,manifest,h,POLICY))
