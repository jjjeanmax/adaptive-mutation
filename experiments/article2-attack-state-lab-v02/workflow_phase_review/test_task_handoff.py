"""Synthetic delivery boundaries only. No incident labels."""
import io
import json
from types import SimpleNamespace
import unittest

from . import task_handoff as hand
from . import test_task_command as cmd
from . import test_task_delegation as acl
from . import test_task_intake as intake


def series(q):
    return [(9, e) for e in cmd.sample(q) + (cmd.evidence() if q == 'q0' else []) + [cmd.capture()]]


def data(rows):
    return [(at, json.dumps(event)) for at, event in sorted(rows, key=lambda x:x[0])]


def wire(guard, rows, issued=11):
    chunk = data([(at,e) for at,e in rows if at < 10])
    entry, = guard.cut(10, [cmd.KEY], guard.events(chunk))
    return (json.dumps(dict(entry, issued_ns=issued)) + '\n').encode()


def read(rows, *, factory=cmd.create, times=(13, 14), raw=None, error=None,
         domain=cmd.KEY[4], receiver='boundary', deadline=7):
    ticks = iter(times)
    log = cmd.Registration(SimpleNamespace(domain=domain, now_ns=lambda:next(ticks)))
    log.pending.extend(data(rows))
    log.failure = error
    if raw is None:
        raw = wire(factory(), rows)
    return list(hand.receive(io.BytesIO(raw), cmd.roster(), factory(), log, receiver, deadline))


class Handoff(unittest.TestCase):
    def test_retains_fresh_singleton_no_new_authority(self):
        for q in cmd.ALL:
            for factory, records in (
                (cmd.create, series(q)),
                (acl.controller, series(q)[:-1]),
                (lambda:intake.ti.Intake([cmd.KEY,cmd.OTHER],cmd.SOURCES,intake.POLICY),
                 intake.pair('q3' if q=='q0' else q, q=='q0')+[(9,e) for e in cmd.sample(q)]),
            ):
                with self.subTest(q=q, profile=factory):
                    row, *missing = read(records, factory=factory)
                    self.assertEqual(row['phases'], [q])
                    self.assertEqual(row['reason'], 'retained')
                    self.assertEqual([row[k] for k in ('tick_ns','issued_ns','received_ns','checked_ns')],
                                     [10,11,13,14])
                    self.assertFalse(row['automatic_defender_action_authorized'])
                    self.assertEqual(len(missing), 2)
                    for item in missing:
                        self.assertEqual(item['reason'], 'missing_delivery')
                        self.assertIsNone(item['received_ns'])
                        self.assertEqual(item['phases'], cmd.ALL)

    def test_strict_cut_and_end_during_transit(self):
        for q in cmd.ALL:
            end = cmd.capture(ref='end',active=False,asof_ns=10)
            for at in (10,11,12,13,14):
                row = read(series(q)+[(at,end)], times=(13,13))[0]
                self.assertEqual(row['issued_phases'], [q])
                self.assertEqual(row['phases'], cmd.ALL if at<13 else [q])
                if at < 13:
                    self.assertIsNone(row['valid_until_ns'])
                    self.assertEqual(row['reason'], 'support_changed')

    def test_late_revocation_peer_and_registration_loss(self):
        revoke = dict(source_id='acl',evidence_id='revoked',
                      body=dict(cmd.binding_fields(cmd.OTHER),kind='revoke',id='team',asof_ns=10))
        for factory, events in ((acl.controller,series('q0')[:-1]), (cmd.create,series('q0'))):
            self.assertEqual(read(events+[(11,revoke)],factory=factory)[0]['phases'],cmd.ALL)
        peer = cmd.capture(cmd.OTHER,ref='peer',process=cmd.capture()['body']['process'])
        for q in cmd.ALL:
            self.assertEqual(read(series(q)+[(11,peer)])[0]['phases'],cmd.ALL)
            self.assertEqual(read(series(q),error=(12,'lost'))[0]['phases'],cmd.ALL)
            self.assertEqual(read(series(q),error=(14,'lost'))[0]['phases'],[q])

    def test_registration_during_computation_is_only_a_veto(self):
        for q in cmd.ALL:
            for at in (13,14,15,16):
                end = cmd.capture(ref='end',active=False,asof_ns=at)
                for rows, failure in ((series(q)+[(at,end)],None), (series(q),(at,'lost'))):
                    row = read(rows,times=(13,16),error=failure)[0]
                    self.assertEqual(row['receipt_phases'], [q])
                    self.assertEqual(row['input_changed_during_check'],at<16)
                    self.assertEqual(row['phases'],cmd.ALL if at<16 else [q])
                    if at<16:
                        self.assertEqual(row['reason'],'newer_input_pending')
                        self.assertIsNone(row['valid_until_ns'])

    def test_no_late_promotion_or_lease_renewal(self):
        events = series('q3')[:-1]+[(11,cmd.capture())]
        row = read(events)[0]
        self.assertEqual(row['receipt_phases'],['q3'])
        self.assertEqual(row['phases'],cmd.ALL)
        self.assertEqual(row['reason'],'original_uncertain')
        refresh = cmd.capture(ref='again',asof_ns=11)
        result = read(series('q3')+[(11,refresh)])[0]
        self.assertEqual(result['valid_until_ns'],19)
        self.assertEqual(read(series('q3'),times=(13,19),deadline=20)[0]['reason'],'original_expired')
        self.assertEqual(read(series('q3'),times=(13,17))[0]['phases'],['q3'])
        self.assertEqual(read(series('q3'),times=(13,18))[0]['reason'],'deadline_missed')

    def test_same_phase_different_invocation(self):
        command = cmd.capture(ref='second',operation_id='op-job-2',operation_version=2,
                              root='job-2-invocation',job='job-2-job',process='job-2-process',
                              tx='call-2-0',observed_ns=12,asof_ns=17)
        for q in cmd.ALL[1:]:
            next_op = cmd.sample(q,2)+[command]
            row = read(series(q)+[(17,e) for e in next_op],times=(18,18),deadline=9)[0]
            self.assertEqual(row['issued_phases'], [q])
            self.assertEqual(row['receipt_phases'], [q])
            self.assertEqual(row['reason'], 'execution_changed')
            self.assertEqual(row['phases'], cmd.ALL)
        r = dict(phases=['q3'],tick_ns=10,valid_until_ns=19)
        self.assertEqual(hand._verdict(r,dict(r,valid_until_ns=14),1,1,14,7),'support_expired')

    def test_one_stamp_per_line_and_two_independent_cursors(self):
        tee = hand.Tee(SimpleNamespace(now_ns=iter([3,5,8]).__next__))
        self.assertTrue(tee.register(b'first'))
        self.assertEqual(tee.issuer.before(4), ([(3,b'first')],None))
        self.assertTrue(tee.register(b'next'))
        self.assertFalse(tee.register(failure='overrun'))
        self.assertFalse(tee.register(b'after_loss'))
        self.assertEqual(tee.recipient.before(8), ([(3,b'first'),(5,b'next')],None))
        self.assertEqual(tee.issuer.before(9), ([(5,b'next')],'overrun'))
        self.assertEqual(tee.recipient.before(9), ([], 'overrun'))

    def test_existing_live_generator_with_exact_registration_tee(self):
        for q in cmd.ALL:
            for revoke in (False, True):
                clock = SimpleNamespace(domain=cmd.KEY[4],now_ns=lambda:9)
                tee = hand.Tee(clock)
                for _, event in series(q):
                    self.assertTrue(tee.register(json.dumps(event)))
                clock.now_ns = lambda:11
                issuer = cmd.c.live(cmd.roster(),cmd.SOURCES,tee.issuer,cmd.POLICY,cmd.SOURCE,12)
                line = (json.dumps(next(issuer))+'\n').encode()
                if revoke:
                    clock.now_ns = lambda:12
                    end = cmd.capture(ref='end',active=False,asof_ns=11)
                    self.assertTrue(tee.register(json.dumps(end)))
                clock.now_ns = iter((13,14)).__next__
                received = list(hand.receive(io.BytesIO(line),cmd.roster(),cmd.create(),
                                             tee.recipient,'boundary',7))
                self.assertEqual(received[0]['issued_phases'], [q])
                self.assertEqual(received[0]['phases'], cmd.ALL if revoke else [q])
                self.assertEqual(sum(r['reason']=='missing_delivery' for r in received), 2)

    def test_control_use_from_different_call_on_same_process(self):
        for q in cmd.ALL[1:]:
            use = cmd.evidence('items' if q=='q1' else 'lookup')[1]
            use['body']['tx'] = 'another-call'
            row = read(series(q)[:-1]+[(12,use)],factory=acl.controller)[0]
            self.assertEqual(row['issued_phases'],[q])
            self.assertEqual(row['phases'],cmd.ALL)
            self.assertEqual(row['receipt_reason'],'conflicting_delegation')

    def test_invalid_stream_cannot_count_as_success(self):
        events = series('q5')
        good = wire(cmd.create(),events)
        for override in (dict(receiver=cmd.SOURCE),dict(domain='different'),dict(deadline=False),
                         dict(raw=good.strip()),dict(raw=good+good,times=(13,14,24)),dict(times=(10,14)),
                         dict(times=(13,12)),dict(raw=wire(cmd.create(),series('q1'))),
                         dict(raw=good.replace(b'false',b'true')),dict(raw=b'{}\n')):
            with self.subTest(override=override), self.assertRaises(ValueError):
                read(events, **override)

    def test_backlog_two_tied_receiver_cuts_and_late_error(self):
        records = series('q3')+[(21,cmd.capture(ref='end',active=False,asof_ns=21))]
        g = cmd.create()
        log = cmd.Registration(SimpleNamespace(domain=cmd.KEY[4],now_ns=lambda:25))
        log.pending.extend(data(records))
        log.failure = (22,'lost')
        tape = []
        for tick, due in hand.schedule(hand.roster_index(cmd.roster(), task_bound=True)):
            batch, error = log.before(tick)
            for r in g.cut(tick,due,g.events(batch),error):
                tape.append(json.dumps(dict(r,issued_ns=tick+1))+'\n')
        rows = read(records,raw=''.join(tape).encode(),times=(25,)*6,error=log.failure)
        self.assertEqual([r['tick_ns'] for r in rows],[10,20,20])
        self.assertEqual(rows[0]['issued_phases'],['q3'])
        self.assertTrue(all(r['receipt_reason']=='registration_unavailable' for r in rows))
        self.assertTrue(all(r['phases']==cmd.ALL for r in rows))
