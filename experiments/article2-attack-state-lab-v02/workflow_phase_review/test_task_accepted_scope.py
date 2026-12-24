"""Synthetic event clocks, enrollment and archive replay of passive gating."""
from copy import deepcopy
from dataclasses import replace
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


BOUND = replace(POLICY, bind_transfer=True)


def bound(rows):
    rows = deepcopy(rows)
    for _, event in rows:
        if event['source_id'] == cm.POLICY.beneficiary:
            event['body'].update(transfer='first', revision=6)
    return rows


def enrolled():
    return a.AcceptedScope([cm.KEY, cm.OTHER], cm.SOURCES, BOUND)


def strict(rows):
    return cm.decision(rows, guard=enrolled())


class BoundScope(unittest.TestCase):
    def test_receiver_local_ids_and_plan_do_not_open_a_new_claim(self):
        own = bound(events(phase='q5'))
        for field in ('tx', 'job', 'process'):
            for index in range(4):
                key = list(cm.OTHER)
                key[index] += '-other'
                key = tuple(key)
                guard = a.AcceptedScope([cm.KEY, key], cm.SOURCES, BOUND)
                other = events(key, token='peer', line='peer')
                intent, observed = [item for _, item in other[1:3]]
                for item in (intent, observed):
                    item['body'][field] = own[2][1]['body'][field]
                self.assertEqual(cm.decision(own+[(9,intent)], guard=guard)['phases'], ['q5'])
                later = cm.decision([(10,observed)], tick=11, guard=guard)
                self.assertEqual(later['phases'], list(cm.PHASES) if index == 3 else ['q5'])
                self.assertEqual(cm.decision([], tick=12, guard=guard), dict(later, tick_ns=12))

    def test_partial_claim_also_invalidates_a_restricted_set(self):
        observed = events(cm.OTHER, token='peer', line='peer')[2][1]
        own = cm.rows()[1:]
        # No reservation, so only q0 and q3 were previously retained.
        self.assertEqual(cm.decision(own)['phases'], ['q0','q3'])
        observed['body']['tx'] = own[1][1]['body']['tx']
        row = cm.decision(own+[(9,observed)])
        self.assertEqual(row['phases'], list(cm.PHASES))
        self.assertIn(observed['evidence_id'], row['evidence_ids'])

    def test_partial_receiver_claim_at_issue_and_in_transit(self):
        # A destination observation arrives without any other log or tick
        # for the neighbouring task. Its plan alone is not proof of a call.
        for phase in cm.PHASES:
            for factory, records in ((cm.create, cm.rows(phase=phase)),
                                     (new, events(phase=phase)),
                                     (enrolled, bound(events(phase=phase)))):
                peer = events(cm.OTHER, token='other', line='separate')[2][1]
                control = cm.hand.read(records + [(9,peer)], factory=factory)[0]
                self.assertEqual(control['phases'], [phase])
                for field in ('tx', 'root', 'job', 'process'):
                    with self.subTest(factory=factory, phase=phase, field=field):
                        bad = deepcopy(peer)
                        bad['body'][field] = records[2][1]['body'][field]
                        row = cm.decision(records + [(9,bad)], guard=factory())
                        self.assertEqual(row['phases'], list(cm.PHASES))
                        self.assertIsNone(row['valid_until_ns'])
                        self.assertIn(bad['evidence_id'], row['evidence_ids'])
                        for ns in (10, 11):
                            result = cm.hand.read(records + [(ns,bad)], factory=factory)[0]
                            self.assertEqual(result['issued_phases'], [phase])
                            self.assertEqual(result['reason'], 'support_changed')
                            self.assertEqual(result['phases'], list(cm.PHASES))
                            self.assertIn(bad['evidence_id'], result['receipt_evidence'])
                            self.assertFalse(result['automatic_defender_action_authorized'])

    def test_foreign_line_before_cut_and_at_consumer(self):
        for mode, decide, factory in ((bound, strict, enrolled), (deepcopy, cut, new)):
            for index in (-3, -2, -1):
                other = mode(events(cm.OTHER, token='neighbor', line='separate'))
                if mode is bound:
                    other[0][1]['body']['transfer'] = 'neighbor'
                collision = other.pop(index)[1]
                collision['body']['line'] = 'portion'
                for neighbours in ([], other):
                    base = mode(events()) + neighbours
                    self.assertEqual(decide(base)['phases'], ['q0'])
                    row = decide(base + [(9, collision)])
                    self.assertEqual(row['reason'], 'shared_receipt_line')
                    self.assertEqual(row['phases'], ['q0','q3'])
                    self.assertIn(collision['evidence_id'], row['evidence_ids'])
                    self.assertIsNone(row['valid_until_ns'])
                    delivered = cm.hand.read(base + [(11, collision)], factory=factory)[0]
                    self.assertEqual(delivered['issued_phases'], ['q0'])
                    self.assertEqual(delivered['reason'], 'support_changed')
                    self.assertEqual(delivered['receipt_reason'], 'shared_receipt_line')
                    self.assertEqual(delivered['phases'], list(cm.PHASES))

    def test_expired_peer_cannot_release_line_or_override_incident(self):
        peer = events(cm.OTHER, token='neighbor')[-2][1]
        peer['body'].update(active=False, end_ns=5)
        self.assertEqual(strict(bound(events())+[(9,peer)])['reason'], 'shared_receipt_line')
        for phase in cm.PHASES[1:]:
            self.assertEqual(strict(bound(events(phase=phase))+[(9,peer)])['phases'], [phase])

    def test_equal_error_in_three_reports(self):
        for phase in cm.PHASES[1:]:
            # Keep each service action, replace only independent provenance.
            rows = events(phase=phase)
            for _, event in rows:
                src = event['source_id']
                if src in ('anchors', 'orders'):
                    event.update(next(x for _, x in events() if x['source_id'] == src))
            self.assertEqual(strict(bound(rows))['phases'], ['q0'])
            for delta in (dict(transfer='other'), dict(revision=7),
                          dict(transfer='other', revision=7)):
                altered = deepcopy(rows)
                for _, item in altered[-3:]:
                    item['body'].update(delta)
                self.assertEqual(cut(altered)['phases'], ['q0'])
                r = strict(bound(altered))
                self.assertEqual(r['phases'], ['q0', phase])
                self.assertEqual(r['reason'], 'different_reserved_transfer')
                self.assertIsNone(r['valid_until_ns'])
                self.assertFalse(r['automatic_defender_action_authorized'])
            # Failure of every source in common remains unobservable.
            same = bound(altered)
            same[0][1]['body'].update(transfer='other', revision=7)
            self.assertEqual(strict(same)['phases'], ['q0'])

    def test_does_not_cancel_separately_supported_incident(self):
        for phase in cm.PHASES[1:]:
            r = strict(bound(events(token='other', phase=phase)))
            self.assertEqual(r['phases'], [phase])
            self.assertEqual(r['observer_profile'], a.BOUND_PROFILE)
            self.assertFalse(r['automatic_defender_action_authorized'])

    def test_reservation_is_prior_and_mandatory(self):
        self.assertEqual(strict(events())['reason'], 'invalid_registration')
        self.assertEqual(cut(bound(events()))['reason'], 'invalid_registration')
        for stamp in (1, 2):
            rows = bound(events())
            rows[0] = (stamp, rows[0][1])
            self.assertEqual(strict(rows)['phases'], ['q0','q3'])
        for key, value in (('transfer',''), ('revision',True), ('revision',0), ('truth','q0')):
            rows = bound(events())
            rows[0][1]['body'][key] = value
            self.assertEqual(strict(rows)['reason'], 'invalid_registration')
        with self.assertRaises(ValueError):
            a.AcceptedScope([cm.KEY], cm.SOURCES, replace(POLICY, bind_transfer=1))

    def test_order_before_first_observed_use(self):
        for d, g, why in ((0,3,'unproven_transfer_order'), (1,1,'unproven_transfer_order'),
                          (1,5,'acceptance_not_before_use'), (6,7,'acceptance_not_before_use')):
            rows = events()
            for k, stamp in ((-3,d), (-2,g)):
                rows[k][1]['body']['asof_ns'] = stamp
                rows[k] = (stamp,rows[k][1])
            self.assertEqual(cut(rows)['phases'], ['q0'])
            self.assertEqual(strict(bound(rows))['reason'], why)

    def test_conflicting_reservation_on_another_task(self):
        other = bound(events(cm.OTHER, line='distinct'))[0]
        result = strict(bound(events())+[other])
        self.assertEqual(result['reason'], 'shared_transfer')
        self.assertIn(other[1]['evidence_id'], result['evidence_ids'])
        other[1]['body'].update(transfer='other')
        self.assertEqual(strict(bound(events())+[other])['phases'], ['q0'])

    def test_withdrawal_at_cut_rechecked_before_use(self):
        rows = bound(events()+[cm.withdraw(10)])
        self.assertEqual(strict(rows[:-1])['phases'], ['q0'])
        result = cm.hand.read(rows, factory=enrolled)[0]
        self.assertEqual(result['issued_phases'], ['q0'])
        self.assertEqual(result['reason'], 'support_changed')
        self.assertEqual(result['phases'], list(cm.PHASES))

    def test_organization_and_replay_require_same_profile(self):
        rows = bound(events())
        expected = strict(rows)
        clock = SimpleNamespace(domain=cm.KEY[4], ns=0)
        clock.now_ns = lambda:clock.ns
        observer = org.OrganizationObserver('east', org.enrolled('east'), clock, acceptance_policy=BOUND)
        for ns,event in sorted(rows, key=lambda x:x[0]):
            clock.ns = ns
            org.put(observer, [event], sender='east')
        # Replay has no measured delivery clock. The simulated observer
        # wakes late, so this estimate has already expired on issue.
        delivered = org.results(observer,clock)[0]
        self.assertEqual(delivered, dict(expected, issued_ns=31))
        self.assertGreaterEqual(delivered['issued_ns'], delivered['valid_until_ns'])
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = cm.archive(root, rows[3:-3])
            doc = dict(profile=a.BOUND_PROFILE, archive_sha256=manifest,
                       receipts=[dict(available_ns=t,event=e) for t,e in rows[:3]+rows[-3:]])
            path = root/'acceptance.json'
            path.write_bytes(json.dumps(doc).encode())
            pin = sha256(path.read_bytes()).hexdigest()
            self.assertEqual(next(a.replay(root,manifest,pin,BOUND)), expected)
            with self.assertRaises(ValueError):
                list(a.replay(root,manifest,pin,POLICY))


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
