"""Synthetic event clocks, enrollment and archive replay of passive gating."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from . import task_accepted_scope as a
from . import test_task_commitment as cm
from . import test_task_organization as org

POLICY = a.Policy(cm.POLICY, 'publisher', 'acceptor', 'reviewer')


def new():
    return a.AcceptedScope([cm.KEY,cm.OTHER], cm.SOURCES, POLICY)


def events(key=cm.KEY, token='first', line='portion', phase='q0'):
    rows = cm.rows(key, line, phase)
    for i, (src, kind, t) in enumerate(zip(
            ('publisher','acceptor','reviewer'),a.TYPES,(1,3,8))):
        b = deepcopy(rows[0][1]['body'])
        del b['action']
        if not i:
            del b['target']
        else:
            b.update(active=True)
        b.update(kind=kind,asof_ns=t,revision=6,transfer=token,end_ns=18)
        rows.append((t,dict(source_id=src,evidence_id=key[-1]+'-side-'+str(i),body=b)))
    return rows


def cut(rows):
    return cm.decision(rows,guard=new())


class Scope(unittest.TestCase):
    def test_confirmed(self):
        r=cut(events())
        self.assertEqual(r['observer_profile'],a.PROFILE)
        self.assertEqual(r['phases'],['q0'])
        self.assertEqual(r['acceptance_status'],'checked')
        self.assertEqual(r['valid_until_ns'],18)
        self.assertFalse(r['automatic_defender_action_authorized'])
        self.assertTrue(all(x['evidence_id'] in r['evidence_ids'] for _,x in events()[-3:]))

    def test_no_message_no_exoneration(self):
        for i in (-1,-2,-3):
            rows=events()
            del rows[i]
            self.assertEqual(cut(rows)['phases'],['q0','q3'])
        for phase in cm.PHASES[1:]:
            self.assertEqual(cut(events(phase=phase)[:-2])['phases'],[phase])

    def test_scope_and_version(self):
        for i in (-1,-2,-3):
            for field in ('line','ticket','transfer','revision','root','job','process','tx','endpoint','client'):
                rows=events()
                rows[i][1]['body'][field]=4 if field=='revision' else 'unexpected'
                with self.subTest(i=i,field=field):
                    self.assertEqual(cut(rows)['phases'],['q0','q3'])
        for i in (-1,-2):
            for field,value in (('active',False),('target','other')):
                rows=events()
                rows[i][1]['body'][field]=value
                self.assertEqual(cut(rows)['phases'],['q0','q3'])

    def test_new_check_must_follow_current_activity_and_receipts(self):
        for field,value in (('asof_ns',6),('end_ns',10)):
            rows=events()
            rows[-1][1]['body'][field]=value
            self.assertEqual(cut(rows)['phases'],['q0','q3'])
        rows=events()
        rows[-2]=(8,rows[-2][1])
        self.assertEqual(cut(rows)['reason'],'read_before_service_or_receipts')
        rows=events()
        rows[-2][1]['body']['asof_ns']=0
        self.assertEqual(cut(rows)['reason'],'reversed_acceptance')

    def test_equal_arrival_is_not_ordered_by_ids_or_input(self):
        for earlier_id in ('a', 'z'):
            for reversed_input in (False, True):
                for active in (True, False):
                    rows=events()
                    extra=deepcopy(rows[-1][1])
                    extra['evidence_id']=earlier_id
                    extra['body'].update(asof_ns=7,active=active)
                    rows.insert(len(rows)-int(reversed_input),(8,extra))
                    with self.subTest(tag=earlier_id,rev=reversed_input,active=active):
                        r=cut(rows)
                        self.assertEqual(r['phases'],['q0','q3'])
                        self.assertEqual(r['reason'],'simultaneous_receiver_reads')
                        self.assertIn(earlier_id,r['evidence_ids'])
                        self.assertIsNone(r['valid_until_ns'])
                        self.assertFalse(r['automatic_defender_action_authorized'])

    def test_tied_later_refresh_cannot_preserve_a_stale_singleton(self):
        rows=events()
        for stamp in (10,11):
            extra=deepcopy(rows[-1][1])
            extra['body'].update(asof_ns=stamp)
            extra['evidence_id']='extra-'+str(stamp)
            rows.append((12,extra))
        record=cm.hand.read(rows,factory=new)[0]
        self.assertEqual(record['issued_phases'],['q0'])
        self.assertEqual(record['phases'],list(cm.PHASES))
        self.assertEqual(record['reason'],'support_changed')

    def test_conflicting_neighbour_without_own_tick(self):
        other=events(cm.OTHER,line='new')
        self.assertEqual(cut(events()+[other[-3]])['reason'],'shared_transfer')
        other[-3][1]['body']['transfer']='separate'
        self.assertEqual(cut(events()+[other[-3]])['phases'],['q0'])

    def test_malformed_and_repeated(self):
        for field,value in [('revision',True),('active',1),('truth','q0'),('end_ns',0)]:
            rows=events()
            rows[-1][1]['body'][field]=value
            self.assertEqual(cut(rows)['reason'],'invalid_registration')
        item=deepcopy(events()[-2])
        item[1]['evidence_id']='again'
        self.assertEqual(cut(events()+[item])['reason'],'acceptance_duplicate')
        with self.assertRaises(ValueError):
            a.AcceptedScope([cm.KEY], cm.SOURCES,a.Policy(cm.POLICY,'requester','u','U'))

    def test_recheck_at_delivery_and_lost_positive(self):
        for active,expected in [(False,'support_changed'),(True,'retained')]:
            e=deepcopy(events()[-1][1])
            e['evidence_id']='changed'
            e['body'].update(active=active,asof_ns=11)
            r=cm.hand.read(events()+[(12,e)],factory=new)[0]
            self.assertEqual(r['reason'],expected)
            self.assertEqual(r['issued_phases'],['q0'])
            self.assertEqual(r['phases'],['q0'] if active else list(cm.PHASES))
        withdrawn=deepcopy(events()[-1][1])
        withdrawn['body'].update(active=False,asof_ns=10)
        withdrawn['evidence_id']='withdrawn'
        r=cm.hand.read(events()+[(10,withdrawn),(12,e)],factory=new)[0]
        self.assertEqual(r['reason'],'support_changed')

    def test_archive_and_strict_boundary(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            data=events()
            manifest=cm.archive(root,data[3:-3])
            side=data[:3]+data[-3:]
            later=deepcopy(side[-1][1])
            later['evidence_id']='revoked'
            later['body'].update(asof_ns=10,active=False)
            doc=dict(profile=a.PROFILE,archive_sha256=manifest,
                     receipts=[dict(available_ns=t,event=e) for t,e in side+[(10,later)]])
            path=root/'acceptance.json'
            path.write_bytes(json.dumps(doc).encode())
            pin=sha256(path.read_bytes()).hexdigest()
            first,second,_=a.replay(root,manifest,pin,POLICY)
            self.assertEqual(first,cut(data))
            self.assertEqual(second['reason'],'disputed_receiver_read')
            path.write_bytes(b'{}')
            with self.assertRaises(ValueError):
                list(a.replay(root,manifest,pin,POLICY))

    def test_organization(self):
        clock=SimpleNamespace(domain=cm.KEY[4],ns=0)
        clock.now_ns=lambda:clock.ns
        enrollment=org.enrolled('east')
        with self.assertRaises(ValueError):
            org.OrganizationObserver('east',enrollment,clock,commitment_policy=cm.POLICY,acceptance_policy=POLICY)
        for sender in ('east','west'):
            clock.ns=0
            observer=org.OrganizationObserver('east',enrollment,clock,acceptance_policy=POLICY)
            for ns,event in sorted(events(),key=lambda x:x[0]):
                clock.ns=ns
                org.put(observer,[event],sender=sender if event['source_id']=='reviewer' else 'east')
            first,_=org.results(observer,clock)
            self.assertEqual(first['observer_profile'],a.PROFILE)
            self.assertEqual(first['phases'],['q0'] if sender=='east' else list(cm.PHASES))
