"""Проверка локальных версий получателя 249 с фактическим циклом выдачи 245."""
from collections import Counter
from threading import Event, Thread
import unittest

from phase_request_revision_receiver import Assignment, Receiver, UNKNOWN
from test_phase_request_fixed_session import Model, events, owner


GRANT = Assignment(9, 3, 5, 11)
COMMON = Assignment(4, 2, 1, 15)
CHANGED = GRANT._replace(plan=8)
PREDICTION = (2, 2)


class Clock:
    def __init__(self):
        self.tick = 600
        self.pending = []

    def __call__(self):
        if self.pending:
            self.tick = self.pending.pop(0)
        else:
            self.tick += 1
        return self.tick


def open_receiver(assignments=(GRANT, GRANT), shared=COMMON):
    seats = [dict(op='seat', session='s', at=1, issued=0, until=10**11,
                  slot=f'w{k}', generation=1, **owner(k)) for k in range(2)]
    # Равное содержимое не должно позволять подменять объекты.
    operands = (bytes(bytearray(32)), bytes(bytearray(32)))
    clock = Clock()
    return Receiver(seats, Model(), operands, 2, assignments, shared, clock=clock), clock


def group(receiver, at, indices=(0, 1)):
    """Одна группа из двух действительных задач и разных токенов."""
    calls, docs, samples, results, args = [], [], [], [], []
    for pos, k in enumerate(indices):
        rows, evidence, close = events(receiver, k, at)
        token = f'tok{at}_{pos}'
        for row in rows[:-1]:
            row['token'] = token
            docs.append(row)
        calls.append(dict(rows[-1]['calls'][0], token=token))
        samples += evidence
        results.append(dict(close['results'][0], token=token))
        args.append((token, receiver.frames[k], receiver.frames[k].operand))
    docs.sort(key=lambda d: d['at'])
    docs.append(dict(op='issue', session='s', at=at, calls=calls, receipts=[], change=None))
    close = dict(op='close', session='s', at=at+4, results=results)
    return docs, samples, close, args


def prepared(assignments=(GRANT, GRANT), shared=COMMON):
    receiver, clock = open_receiver(assignments, shared)
    docs, samples, close, _ = group(receiver, 20)
    initial = receiver.begin(docs, samples, 500)
    if [v[:2] for v in initial] != [UNKNOWN, UNKNOWN] or not receiver.finish(close, 510):
        raise AssertionError('Нет завершённой истории')
    return receiver, clock


def issue(receiver, lifetime=None):
    docs, samples, close, args = group(receiver, 40)
    if lifetime is not None:
        docs[0]['until'] = 40 + lifetime
    ans = receiver.begin(docs, samples, 600)
    return args, close, ans


class ReceiverTests(unittest.TestCase):
    def assert_rejected(self, reply):
        self.assertFalse(reply.accepted)
        self.assertEqual(reply.pair, UNKNOWN)

    def test_two_live_jobs_and_exact_byte_count(self):
        r, _ = prepared()
        a, close, replies = issue(r)
        self.assertEqual([(v.main,v.fixed,v.index) for v in replies],[(2,2,0),(2,2,1)])
        for i in (1, 0):
            result = r.record(*a[i], 11+i)
            self.assertTrue(result.accepted)
            self.assertEqual(result.pair,PREDICTION)
            self.assertLess(result.checked,result.used)
            self.assertLess(result.used,result.done)
        self.assertTrue(r.finish(close,620))
        totals = r.totals()
        self.assertEqual(totals,Counter({(0,PREDICTION):11,(1,PREDICTION):12}))
        totals.clear()
        self.assertEqual(sum(r.totals().values()),23)

    def test_repeated_application_never_reuses_token(self):
        r, _ = prepared()
        a, close, _ = issue(r)
        self.assertTrue(r.record(*a[0],13).accepted)
        self.assert_rejected(r.record(*a[0],17))
        self.assertTrue(r.finish(close,620))
        self.assert_rejected(r.record(*a[1],19))
        self.assertEqual(r.totals(),{(0,PREDICTION):13,(-1,UNKNOWN):36})

    def test_task_edits_in_both_consumption_orders(self):
        for changed in (0,1):
            for edits in ((CHANGED,), (GRANT,), (CHANGED,GRANT), (None,), (None,GRANT)):
                for order in ((0,1),(1,0)):
                    with self.subTest(changed=changed, edits=edits, order=order):
                        r, _ = prepared()
                        a, close, _ = issue(r)
                        before = r.snapshot()
                        for value in edits:
                            r.replace(r.frames[changed],value)
                        now = r.snapshot()
                        k = 1-changed
                        self.assertIs(now[k].task,before[k].task)
                        self.assertIs(now[k].shared,before[k].shared)
                        self.assertEqual(now[k].serial,len(edits))
                        if edits[-1] is None:
                            self.assertIsNone(now[changed])
                        else:
                            self.assertEqual(now[changed].task.number,len(edits))
                            self.assertIsNot(now[changed].task,before[changed].task)
                        for j in order:
                            value = r.record(*a[j],20+j)
                            if j==changed:
                                self.assert_rejected(value)
                            else:
                                self.assertTrue(value.accepted)
                                self.assertEqual(value.pair,PREDICTION)
                        self.assertEqual(r.totals(),{(-1,UNKNOWN):20+changed,(k,PREDICTION):20+k})
                        self.assertTrue(r.finish(close,640))

    def test_each_component_of_grant_matters(self):
        for field in Assignment._fields:
            r, _ = prepared()
            a, _, _ = issue(r)
            r.replace(r.frames[0],GRANT._replace(**{field:getattr(GRANT,field)+1}))
            self.assert_rejected(r.record(*a[0],1))
            self.assertTrue(r.record(*a[1],1).accepted)

    def test_common_change_and_restoration(self):
        for edits in ((None,), (COMMON,), (None,COMMON), (CHANGED,COMMON)):
            r, _ = prepared()
            a, _, _ = issue(r)
            for value in edits:
                r.replace_shared(value)
            for args in a:
                self.assert_rejected(r.record(*args,13))
            self.assertEqual(r.totals(),{(-1,UNKNOWN):26})

    def test_absence_then_approval_requires_new_issue(self):
        for shared in (False,True):
            r, clock = prepared((GRANT if shared else None, GRANT),
                                None if shared else COMMON)
            a, close, _ = issue(r)
            if shared:
                r.replace_shared(COMMON)
            else:
                r.replace(r.frames[0],GRANT)
            self.assert_rejected(r.record(*a[0],4))
            self.assertEqual(r.record(*a[1],7).accepted,not shared)
            self.assertTrue(r.finish(close,630))
            e, samples, c, other = group(r,60)
            clock.tick = 650
            r.begin(e,samples,650)
            self.assertTrue(r.record(*other[0],8).accepted)
            self.assertTrue(r.record(*other[1],9).accepted)
            self.assertTrue(r.finish(c,670))

    def test_cancel_before_or_after_issue(self):
        for before in (False,True):
            r, _ = prepared()
            if before:
                r.revoke('tok40_0')
            a, close, replies = issue(r)
            if not before:
                r.revoke(a[0][0])
            self.assertEqual(replies[0][:2],UNKNOWN if before else PREDICTION)
            self.assert_rejected(r.record(*a[0],2))
            self.assertTrue(r.record(*a[1],3).accepted)
            self.assertTrue(r.finish(close,640))

    def test_cannot_reuse_after_disconnect(self):
        r, _ = prepared()
        a, close, _ = issue(r)
        r.disconnect()
        r.replace_shared(COMMON)
        r.replace(r.frames[0],GRANT)
        self.assertEqual(r.snapshot(),(None,None))
        for args in a:
            self.assert_rejected(r.record(*args,11))
        self.assertTrue(r.finish(close,650))
        other, _ = prepared()
        other_args, _, _ = issue(other)
        self.assert_rejected(other.record(*a[0],12))
        self.assert_rejected(other.record(*other_args[0],18))
        self.assertTrue(other.record(*other_args[1],16).accepted)

    def test_wrong_frame_operand_or_equal_replacement(self):
        for defect in ('operand','frame','same_bytes'):
            r, _ = prepared()
            a, _, _ = issue(r)
            token, f, value = a[0]
            self.assertEqual(value,a[1][2])
            self.assertIsNot(value,a[1][2])
            if defect=='frame':
                f,value = a[1][1:]
            elif defect=='operand':
                value = a[1][2]
            else:
                value = bytes(bytearray(value))
            self.assert_rejected(r.record(token,f,value,8))
            self.assert_rejected(r.record(*a[0],8))
            self.assertTrue(r.record(*a[1],12).accepted)

    def test_life_rechecked_at_use(self):
        for remaining in (1,2,3,4,5):
            r, _ = prepared()
            a, _, _ = issue(r,remaining)
            reply = r.record(*a[0],7)
            self.assertEqual(reply.used,603)
            self.assertEqual(reply.done,604)
            self.assertEqual(reply.accepted,remaining>4)
            self.assertEqual(reply.pair,PREDICTION if remaining>4 else UNKNOWN)
            if remaining==4:
                self.assertEqual(dict(r.totals()),{(-1,UNKNOWN):7})
            self.assertTrue(r.record(*a[1],2).accepted)

    def test_reject_backwards_or_expired_checked_time(self):
        for stamps in ([599,601,602,603],[601,600,602,603],[601,603,602,604],
                       [601,602,610,611]):
            r, clock = prepared()
            a, _, _ = issue(r,10)
            clock.pending = list(stamps)
            self.assert_rejected(r.record(*a[0],5))

    def test_disputed_sample_suppresses_only_its_owner(self):
        r, _ = prepared()
        docs,samples,close,a = group(r,40)
        answers = r.begin(docs,[None,samples[1]],600)
        self.assertEqual(answers[0].index,-1)
        self.assert_rejected(r.record(*a[0],2))
        self.assertTrue(r.record(*a[1],7).accepted)
        self.assertTrue(r.finish(close,620))

    def test_bad_clock_stops_entire_group_and_pays_only_once(self):
        for index in range(4):
            for bad in (590,True,None):
                with self.subTest(index=index,bad=bad):
                    r, clock = prepared()
                    a, close, _ = issue(r)
                    clock.pending=[601,602,603,604]
                    clock.pending[index]=bad
                    # Отдельные последующие отметки не восстанавливают доверие.
                    clock.pending.extend([610,611,612,613])
                    self.assert_rejected(r.record(*a[0],13))
                    self.assertEqual(r.totals()[0,PREDICTION],0)
                    self.assertEqual(r.totals()[-1,UNKNOWN],13)
                    self.assert_rejected(r.record(*a[1],19))
                    self.assertEqual(sum(r.totals().values()),32)
                    self.assertEqual(r.totals()[-1,UNKNOWN],32)
                    self.assertFalse(r.finish(close,630))

    def test_final_stamp_rollback_preserves_prior_legitimate_bytes(self):
        r, clock = prepared()
        docs,samples,close,a = group(r,40,(0,0,1))
        r.begin(docs,samples,600)
        self.assertTrue(r.record(*a[0],3).accepted)
        clock.pending=[605,606,607,606]
        self.assert_rejected(r.record(*a[1],5))
        self.assert_rejected(r.record(*a[2],7))
        self.assertEqual(r.totals(),{(0,PREDICTION):3,(-1,UNKNOWN):12})
        self.assertFalse(r.finish(close,630))

    def test_binding_not_equivalent_to_unambiguous_phase(self):
        r, clock = open_receiver()
        docs,samples,close,a=group(r,20)
        replies=r.begin(docs,samples,500)
        self.assertEqual(replies[0][:2],UNKNOWN)
        result=r.record(*a[0],6)
        self.assertTrue(result.accepted)
        self.assertEqual(result.pair,UNKNOWN)
        self.assertEqual(r.totals(),{(0,UNKNOWN):6})
        self.assertTrue(r.finish(close,clock.tick+1))

    def test_change_during_counter_commit_is_serialized(self):
        # Источник времени сигнализирует о начале записи уже под блокировкой.
        started,requested,finished=Event(),Event(),Event()
        r, clock = prepared()
        docs,samples,close,a = group(r,40,(0,0,1))
        r.begin(docs,samples,600)

        def clock_during_change():
            if not started.is_set():
                started.set()
                self.assertTrue(requested.wait(5))
            self.assertFalse(finished.is_set())
            return clock()

        def remove():
            if started.wait(5):
                requested.set()
                r.replace(r.frames[0],None)
                finished.set()

        # Установка источника времени до запуска второго потока.
        r._clock=clock_during_change
        worker=Thread(target=remove,daemon=True)
        worker.start()
        try:
            self.assertTrue(r.record(*a[0],13).accepted)
        finally:
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertTrue(finished.is_set())
        r._clock=clock
        self.assert_rejected(r.record(*a[1],17))
        self.assertTrue(r.record(*a[2],19).accepted)
        self.assertEqual(r.totals(),{(0,PREDICTION):13,(-1,UNKNOWN):17,(1,PREDICTION):19})
        self.assertTrue(r.finish(close,650))

    def test_token_reused_in_next_group(self):
        r, clock = prepared()
        a, close, _ = issue(r)
        self.assertTrue(r.record(*a[0],3).accepted)
        self.assertTrue(r.finish(close,620))
        docs,samples,_,_ = group(r,60)
        clock.tick=630
        for row in docs[:-1]:
            if row['token']=='tok60_0':
                row['token']=a[0][0]
        docs[-1]['calls'][0]['token']=a[0][0]
        ans = r.begin(docs,samples,630)
        self.assertEqual([v[:2] for v in ans],[UNKNOWN,UNKNOWN])
        self.assert_rejected(r.record(*a[0],5))

    def test_bad_length_or_change_does_not_alter_totals(self):
        r, _ = prepared()
        a, _, _ = issue(r)
        current=r.snapshot()
        for value in (-1,True,1<<63,3.0,None):
            with self.assertRaises(ValueError):
                r.record(*a[0],value)
        for malformed in (tuple(GRANT),GRANT._replace(plan=0),GRANT._replace(version=True)):
            with self.assertRaises(ValueError):
                r.replace(r.frames[0],malformed)
            with self.assertRaises(ValueError):
                r.replace_shared(malformed)
        with self.assertRaises(ValueError):
            r.replace(object(),GRANT)
        self.assertEqual(r.snapshot(),current)
        self.assertFalse(r.totals())
        self.assertTrue(r.record(*a[0],5).accepted)

    def test_three_requests_one_group_keep_neighbor(self):
        r, _ = prepared()
        docs,samples,close,a = group(r,40,(0,1,1))
        replies = r.begin(docs,samples,600)
        self.assertEqual([v.index for v in replies],[0,1,1])
        self.assertTrue(r.record(*a[1],7).accepted)
        r.replace(r.frames[1],None)
        self.assert_rejected(r.record(*a[2],11))
        self.assertTrue(r.record(*a[0],9).accepted)
        self.assertEqual(r.totals(),{(0,PREDICTION):9,(1,PREDICTION):7,(-1,UNKNOWN):11})
        self.assertTrue(r.finish(close,640))


if __name__=='__main__':
    unittest.main()
