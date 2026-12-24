"""Transport controls only. Examples do not estimate attack detection accuracy."""
from io import BytesIO
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live96
from adaptive95 import Adaptive
from live98 import ALL, DUE, FIRST, STEP, Receiver, Stream, at_receiver, envelope, pack, parse, serve


def row(tick, task='a', *, final=False, missing=None, traffic=False):
    sources = {name: name != missing for name in ('flow', 'auth', 'http')}
    events = []
    if traffic and sources['http']:
        stamp = (tick-1) / 20
        events.append(dict(source='http', occurred_s=stamp, received_s=stamp,
                           method='GET', status=200, bytes=123, local_ref=[0, 1]))
    return dict(session='s'*12, task=task*12, tick=tick, final=final,
                sources=sources, events=events)


def controlled(policy, tick, current, previous, task='a', *, final=False, healthy=True):
    """Drive the same scheduling rule with explicitly controlled model outputs."""
    ids = ('s'*12, task*12)
    cut = tick * STEP
    answer = policy.update(ids, cut, cut, current, previous, available=healthy, final=final)
    return envelope(dict(session=ids[0], task=ids[1], tick=tick, cut_ns=cut,
                         request_ns=answer.request_ns, deadline_ns=answer.request_ns+DUE,
                         reason=answer.reason, source_status='observed' if healthy else 'missing_source',
                         possible=list(answer.possible), current=current, interval=previous), final)


class Control(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.control, cls.stream = live96.Stream(), Stream()

    def test_loss_on_service_tick_and_recovery(self):
        # Compare actual heads on identical inputs. The old wire format gives
        # a spurious request time of 300 ms to the health report on tick 6.
        replies = []
        for i in range(4, 27):
            event = row(i, missing='auth' if i == 6 else None, traffic=True, final=i == 26)
            before, after = self.control.update(event), self.stream.update(event)
            for name in ('current', 'interval', 'source_status', 'possible', 'reason'):
                self.assertEqual(before[name], after[name])
            if i == 6:
                self.assertEqual(before['request_ns'], 300_000_000)
                self.assertEqual(after['kind'], 'status')
                self.assertEqual(after['reason'], 'missing_source')
                self.assertIsNone(after['request_ns'])
                self.assertIsNone(after['deadline_ns'])
            if 6 < i < 22:
                self.assertEqual(after['source_status'], 'recovering')
                self.assertEqual(after['possible'], list(ALL))
            if i == 22:
                self.assertEqual(after['source_status'], 'observed')
            self.assertEqual(at_receiver(after, i*STEP)['decision'], after['decision'])
            if after['decision']:
                replies.append(after['request_ns'])
        self.assertEqual(replies, [i*FIRST for i in range(1, 7)])

    def test_pending_loss_is_a_real_reply(self):
        stream = self.stream
        self.assertEqual(stream.update(row(4, 'b'))['kind'], 'pending')
        other = stream.update(row(4, 'c', missing='flow'))
        self.assertEqual((other['kind'], other['reason']), ('decision', 'missing_source'))
        answer = stream.update(row(5, 'b', missing='http'))
        self.assertTrue(answer['decision'])
        self.assertEqual((answer['request_ns'], answer['cut_ns']), (FIRST, FIRST + STEP))
        self.assertEqual(answer['possible'], list(ALL))
        self.assertEqual(at_receiver(answer, FIRST+STEP)['reason'], 'missing_source')
        for task in ('b', 'c'):
            first = 6 if task == 'b' else 5
            for i in range(first, 9):
                ack = stream.update(row(i, task, missing='auth', final=i == 8))
                self.assertEqual(ack['decision'], i == 8)
                self.assertEqual(ack['kind'], 'decision' if i == 8 else 'status')
        with self.assertRaises(ValueError):
            stream.update(row(9, 'b'))

    def test_pending_close_and_invalid_retry(self):
        src = BytesIO(b'{}\n' + pack(row(4)) + pack(row(6)) + pack(row(5, final=True))
                      + pack(row(4, 'b', final=True)))
        dest = BytesIO()
        serve(src, dest)
        records = [parse(line) for line in dest.getvalue().splitlines()]
        self.assertEqual([r['kind'] for r in records],
                         ['invalid', 'pending', 'invalid', 'decision', 'decision'])
        self.assertEqual([r['reason'] for r in records[-2:]], ['uncertain', 'no_followup'])
        self.assertTrue(all(not r['decision'] for r in records[:3]))
        self.assertEqual(records[3]['request_ns'], FIRST)
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            serve(BytesIO(pack(row(4))), BytesIO())


class Clock(unittest.TestCase):
    def test_intermediate_loss_patterns(self):
        # Two requests, each time either agreeing or requiring a follow-up.
        # Exhaust the health patterns, including loss on ticks 7 and 11.
        for mask in range(256):
            for modes in range(4):
                policy, receiver = Adaptive(), Receiver()
                replies = []
                for i in range(8):
                    ack = controlled(policy, i+4, 3, 3 if modes & (1 << (i//4)) else 6,
                                     healthy=not mask & (1 << i), final=i == 7)
                    reply = receiver.update(ack, (i+4)*STEP)
                    if reply['decision']:
                        replies.append(reply['request_ns'])
                self.assertEqual(replies, [FIRST, 2*FIRST])

    def test_changed_phase_does_not_restart_deadline(self):
        policy = Adaptive()
        notice = controlled(policy, 4, 4, 3)
        answer = controlled(policy, 5, 5, 6)
        self.assertEqual(notice['kind'], 'pending')
        self.assertEqual((answer['reason'], answer['possible']), ('refreshed', [5]))
        self.assertEqual(answer['deadline_ns'], FIRST+DUE)
        self.assertEqual(at_receiver(answer, FIRST+DUE)['possible'], [5])
        late = at_receiver(answer, FIRST+DUE+1)
        self.assertEqual(late['reason'], 'overdue')
        self.assertEqual(late['possible'], list(ALL))
        self.assertEqual(answer['possible'], [5])
        with self.assertRaises(ValueError):
            at_receiver(answer, FIRST+STEP-1)
        with self.assertRaises(ValueError):
            at_receiver(dict(answer, deadline_ns=FIRST+STEP+DUE), FIRST+DUE+1)
        with self.assertRaises(ValueError):
            at_receiver(dict(answer, possible=[4]), FIRST+DUE)

    def test_outage_and_scope_order(self):
        policy, receiver = Adaptive(), Receiver()
        older = controlled(policy, 4, 3, 3)
        other = controlled(policy, 4, 0, 0, 'b')
        loss = controlled(policy, 5, 6, 6, healthy=False)
        status = receiver.update(loss, FIRST+STEP)
        self.assertFalse(status['decision'])
        delayed = receiver.update(older, FIRST+STEP+1)
        self.assertEqual((delayed['decision'], delayed['reason']), (False, 'superseded'))
        self.assertEqual(receiver.update(other, FIRST+STEP+2)['possible'], [0])
        self.assertFalse(receiver.update(other, FIRST+STEP+3)['decision'])
        with self.assertRaises(ValueError):
            receiver.update(other, FIRST+STEP+1)

    def test_recovery_after_missing_health_notification(self):
        policy, receiver = Adaptive(), Receiver()
        old = controlled(policy, 4, 5, 5)
        controlled(policy, 5, 6, 6, healthy=False)
        recovery = dict(controlled(policy, 6, 6, 6), source_status='recovering')
        self.assertFalse(receiver.update(recovery, 6*STEP)['decision'])
        self.assertEqual(receiver.update(old, 6*STEP+1)['reason'], 'superseded')

    def test_closed_stream_has_no_usable_decision(self):
        policy, receiver = Adaptive(), Receiver()
        before = controlled(policy, 4, 2, 2)
        status = controlled(policy, 5, 6, 6, final=True)
        self.assertFalse(receiver.update(status, FIRST+STEP)['decision'])
        self.assertFalse(receiver.update(before, FIRST+STEP+1)['decision'])
        last = controlled(policy, 4, 2, 2, 'c', final=True)
        accepted = receiver.update(last, FIRST)
        self.assertTrue(accepted['decision'])
        self.assertEqual(accepted['reason'], 'observation_ended')
        self.assertEqual(accepted['possible'], list(ALL))
        self.assertEqual(last['possible'], [2])

    def test_pending_notice_and_superseded_decision(self):
        policy, receiver = Adaptive(), Receiver()
        old = controlled(policy, 4, 3, 3)
        for i in (5, 6, 7):
            controlled(policy, i, 6, 6)
        notice = controlled(policy, 8, 3, 4)
        fresh = controlled(policy, 9, 0, 6)
        self.assertFalse(receiver.update(notice, 8*STEP)['decision'])
        self.assertFalse(receiver.update(old, 8*STEP+1)['decision'])
        self.assertEqual(receiver.update(fresh, 9*STEP)['possible'], [0])
        self.assertFalse(receiver.update(fresh, 9*STEP+1)['decision'])


if __name__ == '__main__':
    unittest.main()
