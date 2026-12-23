"""Invented clocks and events. These tests are not incident evidence."""
from copy import deepcopy
from hashlib import sha256
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from . import task_commitment as cm
from . import task_handoff
from . import test_task_intake as ti
from . import test_task_handoff as hand
from .test_task_cohort import OTHER, KEY, SOURCES, PHASES, paired, sample, archive
from .test_task_lineage import find


POLICY = cm.Policy('requester', 'receiver', 'beneficiary', 100)


def create():
    return cm.Commitments([KEY, OTHER], SOURCES, POLICY)


def rows(key=KEY, line='portion', phase='q0'):
    obs = sample(phase) if key == KEY else paired(phase, key)
    scope = ti.pair('q3' if phase == 'q0' else phase, key=key)
    for _, event in scope:
        event['body']['tx'] = find(obs, 'client')['items'][0]['id']
    entry = deepcopy(scope[0][1]['body'])
    entry.update(kind=cm.RESERVE, line=line)
    record = dict(body=entry, evidence_id=key[-1]+'-reservation', source_id='beneficiary')
    return [(0, record), *scope, *((9, e) for e in obs)]


def withdraw(t=10):
    event = rows()[0][1]
    event['body'].update(kind=cm.WITHDRAW, asof_ns=t, end_ns=t+1)
    event['evidence_id'] = 'withdrawal'
    return t, event


def decision(records, tick=10, *, guard=None, due=(KEY,)):
    guard = guard or create()
    return guard.cut(tick, due, guard.events(hand.data(records)))[0]


class ReceiverCommitment(unittest.TestCase):
    def test_book_rejects_retroactive_registration(self):
        b = cm.Book()
        def reserve(t):
            return cm.Entry(('attempt',),'L','T','unit',0,20,t,str(t),t>1)
        b.add(reserve(1))
        for _ in range(2):
            self.assertIsNotNone(b.at(('attempt',),10,before=3,max_age=100)[0])
        with self.assertRaises(ValueError):
            b.add(reserve(4))
        with self.assertRaises(ValueError):
            b.at(('attempt',),9,before=3,max_age=100)
        b.add(reserve(10))
        self.assertEqual(b.at(('attempt',),11,before=3,max_age=100)[1],'withdrawn_reservation')

    def test_confirmed_and_missing(self):
        ordinary = decision(rows())
        self.assertEqual(ordinary['phases'], ['q0'])
        self.assertEqual(ordinary['observer_profile'], cm.PROFILE)
        self.assertEqual(ordinary['valid_until_ns'], 21)
        self.assertIn(ordinary['reservation_ref'], ordinary['evidence_ids'])
        for i in range(3):
            block = rows()
            del block[i]
            response = decision(block)
            self.assertEqual(response['phases'], ['q0', 'q3'])
            self.assertIsNone(response['valid_until_ns'])
            self.assertFalse(response['automatic_defender_action_authorized'])

    def test_repeated_ticket_single_portion(self):
        for other_line in ('portion', 'another'):
            batch = rows() + rows(OTHER, other_line)
            guard = create()
            out = guard.cut(10, [KEY, OTHER], guard.events(hand.data(batch)))
            for row in out:
                self.assertEqual(row['phases'], ['q0','q3'] if other_line=='portion' else ['q0'])
                self.assertFalse(row['automatic_defender_action_authorized'])
        self.assertEqual(decision(rows()+rows(OTHER)[:1])['reason'], 'shared_or_retired_line')

    def test_consistent_documents_cannot_hide_reservation_disagreement(self):
        for field in ('target','ticket',*cm.IDENTITY,'operation_id'):
            batch = rows()
            batch[0][1]['body'][field] = 'different'
            self.assertIn('q0',decision(batch)['phases'])
            self.assertIn('q3',decision(batch)['phases'])
        other = rows(OTHER,'another')[0]
        other[1]['body']['tx'] = rows()[0][1]['body']['tx']
        self.assertEqual(decision(rows()+[other])['phases'],list(PHASES))

    def test_time_and_duplicate_boundaries(self):
        self.assertEqual(decision([(1, rows()[0][1]), *rows()[1:]])['reason'],
                         'reservation_outside_window')
        for end in (10,11):
            a = rows()
            a[0][1]['body']['end_ns'] = end
            self.assertEqual(len(decision(a)['phases']), 2 if end==10 else 1)
        dup = rows()[0][1]
        dup['evidence_id'] = 'duplicate'
        self.assertEqual(decision(rows()+[(0,dup)])['reason'], 'conflicting_reservation')

    def test_receiving_data_does_not_confirm_permission_to_save(self):
        events = rows()
        events[0][1]['body']['action'] = 'retain'
        self.assertEqual(decision(events)['reason'], 'disputed_commitment')
        self.assertEqual(decision(events)['phases'], ['q0', 'q3'])
        del events[0][1]['body']['action']
        self.assertEqual(decision(events)['phases'], list(PHASES))

    def test_withdrawal_survives_new_copy_and_late_record(self):
        for at in (0, 9):
            self.assertEqual(decision(rows()+[withdraw(at)])['reason'],'withdrawn_reservation')
        guard = create()
        self.assertEqual(decision(rows(),guard=guard)['phases'],['q0'])
        self.assertEqual(decision([withdraw()],11,guard=guard)['reason'],'withdrawn_reservation')
        reissue = rows()[0][1]
        reissue['evidence_id'] = 'replacement'
        self.assertEqual(decision([(11, reissue)],12,guard=guard)['reason'],'withdrawn_reservation')

    def test_no_invented_or_cleared_incident(self):
        for phase in PHASES[1:]:
            for evidence in (rows(phase=phase), rows(phase=phase)[1:]):
                self.assertEqual(decision(evidence)['phases'], [phase])
        events = rows()
        find([e for t,e in events], 'orders')['items'] = []
        self.assertEqual(decision(events)['phases'],['q0','q3'])

    def test_invalid_facts_and_aliased_source(self):
        with self.assertRaises(ValueError):
            cm.Commitments([KEY],SOURCES,cm.Policy('requester','receiver',' ORDERS ',10))
        for name, value in (('phase','q0'),('line',''),('operation_version',True),('end_ns',0),
                            ('kind','other'),('asof_ns',1)):
            a = rows()
            a[0][1]['body'][name] = value
            self.assertEqual(decision(a)['phases'],list(PHASES))

    def test_recheck_on_receipt(self):
        for extra, expected in (([], 'retained'), ([withdraw(12)],'support_changed'),
                                ([withdraw(13)], 'newer_input_pending')):
            row = hand.read(rows()+extra, factory=create)[0]
            self.assertEqual(row['issued_phases'],['q0'])
            self.assertEqual(row['reason'],expected)
            self.assertEqual(row['phases'],['q0'] if expected=='retained' else list(PHASES))
        r = rows()
        r[0][1]['body']['end_ns']=14
        self.assertEqual(hand.read(r, factory=create)[0]['reason'],'original_expired')

    def test_receipt_horizon_for_every_phase(self):
        for q in PHASES:
            for arrived, checked, deadline, reason in (
                    (19, 19, 9, 'retained'),
                    (18, 19, 8, 'deadline_missed'),
                    (19, 20, 10, 'superseded'),
                    (20, 20, 11, 'superseded')):
                with self.subTest(q=q, arrived=arrived, checked=checked, deadline=deadline):
                    r = hand.read(rows(phase=q), factory=create,
                                  times=(arrived, checked), deadline=deadline)[0]
                    self.assertEqual(r['issued_phases'], [q])
                    self.assertEqual(r['receipt_phases'], [q])
                    self.assertEqual(r['reason'], reason)
                    self.assertEqual(r['phases'], [q] if reason == 'retained' else list(PHASES))
                    self.assertEqual(r['valid_until_ns'], 20 if reason == 'retained' else None)
                    self.assertFalse(r['automatic_defender_action_authorized'])

    def test_tied_checks_respect_each_tasks_last_interval(self):
        log = rows(phase='q3') + rows(OTHER, 'another', 'q5')
        # Both final ticks are at 20. The default end is 21 for the first
        # task, while the other task explicitly grants a longer interval.
        roster = hand.cmd.roster()
        for task in roster:
            if task['task_id'] == OTHER[-1]:
                task['end_ns'] = 27
        producer = create()
        tape = []
        grids = task_handoff.roster_index(roster, task_bound=True)
        for tick, due in task_handoff.schedule(grids):
            batch = hand.data(log) if tick == 10 else []
            for original in producer.cut(tick, due, producer.events(batch)):
                tape.append(json.dumps(dict(original, issued_ns=tick)) + '\n')
        for checked in (20, 21, 26, 27):
            times = iter((11, 12, 20, checked, checked, checked))
            clock = SimpleNamespace(domain=KEY[4], now_ns=times.__next__)
            registration = task_handoff.Registration(clock)
            registration.pending.extend(hand.data(log))
            results = list(task_handoff.receive(io.BytesIO(''.join(tape).encode()), roster,
                           create(), registration, 'boundary', 20))
            self.assertEqual(len(results), 3)
            self.assertEqual(results[0]['valid_until_ns'], 20)
            for row in results[1:]:
                other = row['task_id'] == OTHER[-1]
                end = 27 if other else 21
                phase = 'q5' if other else 'q3'
                self.assertEqual(row['issued_phases'], [phase])
                self.assertEqual(row['reason'], 'retained' if checked < end else 'superseded')
                self.assertEqual(row['valid_until_ns'], end if checked < end else None)
                self.assertEqual(row['phases'], [phase] if checked < end else list(PHASES))

    def test_archive_strict_prefix_and_pins(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = rows()
            manifest = archive(root, data[3:])
            doc = dict(profile=cm.PROFILE, archive_sha256=manifest,
                       receipts=[dict(available_ns=t,event=e) for t,e in data[:3]+[withdraw()]])
            file = root/'commitments.json'
            file.write_bytes(json.dumps(doc).encode())
            pin = sha256(file.read_bytes()).hexdigest()
            first, second, _ = cm.replay(root,manifest,pin,POLICY)
            self.assertEqual(first,decision(data))
            self.assertEqual(second['reason'],'withdrawn_reservation')
            file.write_bytes(b'{}')
            with self.assertRaises(ValueError):
                list(cm.replay(root,manifest,pin,POLICY))

    def test_org_pre_enrollment_and_transport(self):
        from . import test_task_organization as org
        for sender in ('east','west'):
            clock = org.SimpleNamespace(domain=KEY[4], ns=0)
            clock.now_ns = lambda: clock.ns
            observer = org.OrganizationObserver('east', org.enrolled('east'), clock,
                                                commitment_policy=POLICY)
            for ns, event in sorted(rows()+[withdraw()], key=lambda pair: pair[0]):
                clock.ns = ns
                source = sender if event['source_id'] == 'beneficiary' else 'east'
                org.put(observer,[event],sender=source)
            a, b = org.results(observer,clock)
            self.assertEqual(a['observer_profile'], cm.PROFILE)
            self.assertEqual(a['phases'], ['q0'] if sender=='east' else list(PHASES))
            self.assertNotEqual(b['phases'], ['q0'])
