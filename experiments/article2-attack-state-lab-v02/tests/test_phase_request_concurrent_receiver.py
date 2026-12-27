"""Passive numerical work. Event gates, not wall-clock delays, control the race."""
from threading import Event, Thread
from time import monotonic
import unittest

from phase_request_concurrent_receiver import ConcurrentReceiver
from test_phase_request_fixed_session import Model, owner
from test_phase_request_revision_receiver import (
    CHANGED, COMMON, GRANT, PREDICTION, UNKNOWN, Clock, group,
)


class Gate(Model):
    """Stop the first nonempty inference while the reader owns its inner lock."""
    def __init__(self):
        self.inside = Event()
        self.release = Event()
        self.timeout = Event()
        self.history_lengths = []

    def infer(self, history, method, service, kind):
        self.history_lengths.append(len(history))
        self.inside.set()
        if not self.release.wait(3):
            self.timeout.set()
            raise TimeoutError("forecast waited for consumer")
        return super().infer(history, method, service, kind)


class TimedClock(Clock):
    callback = None

    def __call__(self):
        if self.callback:
            fn, self.callback = self.callback, None
            fn()
        return super().__call__()


class ConcurrentTests(unittest.TestCase):
    def receiver(self, model=None, assignments=(GRANT,GRANT), shared=COMMON):
        seats = [dict(op="seat",session="s",issued=0,at=1,until=10**11,
                      slot=f"w{k}",generation=1,**owner(k)) for k in (0,1)]
        operands = tuple(bytes(bytearray(32)) for _ in seats)
        self.assertIsNot(operands[0],operands[1])
        clock = TimedClock()
        r = ConcurrentReceiver(seats,model or Model(),operands,2,assignments,
                               shared,clock=clock)
        self.addCleanup(r.close)
        if isinstance(model,Gate):
            self.addCleanup(model.release.set)
        return r,clock

    def probe(self,r,job):
        # Wait only in the test harness for a deliberately delivered forecast.
        stop = monotonic()+3
        pause = Event()
        while True:
            result = r.probe(job)
            if result is not None:
                return result
            if monotonic()>=stop:
                self.fail("no publication")
            pause.wait(.001)

    def start(self,r,clock,cut=40,indices=(0,1)):
        events,samples,closure,args = group(r,cut,indices)
        return r.submit(events,samples,clock.tick),closure,args

    def primed(self,model=None):
        r,c = self.receiver(model)
        j,close,args = self.start(r,c,20)
        self.probe(r,j)
        for arg in args:
            value = r.record(j,*arg,0)
            self.assertTrue(value.accepted)
            self.assertEqual(value.pair,UNKNOWN)
        r.finish(j,close)
        return r,c

    def rejected(self,result):
        self.assertFalse(result.accepted)
        self.assertEqual(result.pair,UNKNOWN)

    def test_nonblocking_first_use_then_later_forecast_for_other_position(self):
        gate = Gate()
        r,c = self.primed(gate)
        j,close,args = self.start(r,c)
        self.assertTrue(gate.inside.wait(3))
        self.assertIsNone(r.probe(j))
        miss = r.record(j,*args[0],7)
        self.rejected(miss)
        self.assertEqual(miss.checked,-1)
        self.assertFalse(gate.timeout.is_set())
        gate.release.set()
        arrival = self.probe(r,j)
        self.assertEqual(r.probe(j),arrival)
        self.assertLess(miss.done,arrival)
        with self.assertRaises(ValueError):
            r.record(j,*args[0],7)
        hit = r.record(j,*args[1],11)
        self.assertTrue(hit.accepted)
        self.assertEqual(hit.pair,PREDICTION)
        answers,sent = r.finish(j,close)
        self.assertTrue(miss.done < sent < arrival < hit.checked < hit.used < hit.done)
        self.assertEqual([x[:2] for x in answers],[PREDICTION]*2)
        self.assertEqual(r.totals(),{(-1,UNKNOWN):7,(1,PREDICTION):11})

    def test_audit_cannot_promote_a_late_answer_but_history_advances(self):
        gate = Gate()
        r,c = self.primed(gate)
        j,close,args = self.start(r,c,40,(0,0))
        self.assertTrue(gate.inside.wait(3))
        for index,arg in enumerate(args):
            self.assertIsNone(r.probe(j))
            self.rejected(r.record(j,*arg,3+index))
        self.assertFalse(gate.timeout.is_set())
        gate.release.set()
        answers,_ = r.finish(j,close)
        self.assertEqual([x[:2] for x in answers],[PREDICTION]*2)
        self.assertIsNone(j.arrival)
        self.assertEqual(r.totals(),{(-1,UNKNOWN):7})
        j2,close2,args2 = self.start(r,c,60)
        with self.assertRaises(ValueError):
            r.probe(j)
        with self.assertRaises(ValueError):
            r.record(j,*args[0],8)
        self.probe(r,j2)
        for arg in args2:
            self.assertTrue(r.record(j2,*arg,5).accepted)
        r.finish(j2,close2)
        self.assertEqual(gate.history_lengths,[1,1,3,1])
        self.assertEqual(r.totals(),{(-1,UNKNOWN):7,(0,PREDICTION):5,(1,PREDICTION):5})

    def test_version_rebound_during_calculation_and_next_group(self):
        for replacement in (None, CHANGED, GRANT):
            with self.subTest(replacement=replacement):
                gate = Gate()
                r,c = self.primed(gate)
                j,close,args = self.start(r,c)
                self.assertTrue(gate.inside.wait(3))
                r.replace(r.frames[0],replacement)
                r.replace(r.frames[0],GRANT)
                self.assertFalse(gate.timeout.is_set())
                gate.release.set()
                self.probe(r,j)
                self.assertTrue(r.record(j,*args[1],5).accepted)
                self.rejected(r.record(j,*args[0],7))
                r.finish(j,close)
                j,close,args = self.start(r,c,60,(0,))
                self.probe(r,j)
                self.assertTrue(r.record(j,*args[0],9).accepted)
                r.finish(j,close)
                self.assertEqual(r.totals(),{(-1,UNKNOWN):7,(0,PREDICTION):9,(1,PREDICTION):5})

    def test_shared_version_or_loss_after_reception(self):
        for change in ("recreate","restore","offline"):
            with self.subTest(change=change):
                r,c = self.primed()
                j,close,args = self.start(r,c)
                self.probe(r,j)
                if change=="offline":
                    r.disconnect()
                else:
                    r.replace_shared(None if change=="recreate" else CHANGED)
                    r.replace_shared(COMMON)
                for arg in args:
                    self.rejected(r.record(j,*arg,7))
                r.finish(j,close)
                self.assertEqual(r.totals(),{(-1,UNKNOWN):14})

    def test_initially_missing_assignment_restored_for_new_group(self):
        for shared in (False,True):
            with self.subTest(shared=shared):
                r,c = (self.receiver(shared=None) if shared else
                       self.receiver(assignments=(None,GRANT)))
                j,close,args = self.start(r,c,20)
                self.probe(r,j)
                self.rejected(r.record(j,*args[0],3))
                self.assertEqual(r.record(j,*args[1],5).accepted,not shared)
                r.finish(j,close)
                if shared:
                    r.replace_shared(COMMON)
                else:
                    r.replace(r.frames[0],GRANT)
                j,close,args = self.start(r,c)
                self.probe(r,j)
                for arg in args:
                    self.assertTrue(r.record(j,*arg,7).accepted)
                r.finish(j,close)
                totals = r.totals()
                self.assertEqual(sum(totals.values()),22)
                self.assertEqual(totals[-1,UNKNOWN],8 if shared else 3)
                self.assertEqual(totals[0,PREDICTION],7)
                self.assertEqual(totals[1,PREDICTION],7)

    def test_revocation_is_local_to_one_call_not_the_frame(self):
        r,c = self.primed()
        j,close,args = self.start(r,c,40,(0,0,1))
        self.probe(r,j)
        r.revoke(args[0][0])
        self.rejected(r.record(j,*args[0],3))
        self.assertTrue(r.record(j,*args[1],5).accepted)
        self.assertTrue(r.record(j,*args[2],7).accepted)
        r.finish(j,close)
        self.assertEqual(r.totals(),{(-1,UNKNOWN):3,(0,PREDICTION):5,(1,PREDICTION):7})

    def test_wrong_operand_or_frame_after_forecast(self):
        for wrong in ("operand","both"):
            with self.subTest(wrong=wrong):
                r,c = self.primed()
                j,close,args = self.start(r,c)
                self.probe(r,j)
                frame = r.frames[int(wrong=="both")]
                self.rejected(r.record(j,args[0][0],frame,r.frames[1].operand,2))
                self.assertTrue(r.record(j,*args[1],3).accepted)
                r.finish(j,close)
                self.assertEqual(r.totals(),{(-1,UNKNOWN):2,(1,PREDICTION):3})

    def test_expiry_at_use_or_commit_is_inclusive_failure(self):
        # One tick each for forecast, receipt, take, check, use and commit.
        for lifetime in (4,5,6,7):
            with self.subTest(lifetime=lifetime):
                r,c = self.primed()
                rows,samples,closure,args = group(r,40)
                rows[0]["until"] = 40+lifetime
                start = c.tick
                j = r.submit(rows,samples,start)
                self.probe(r,j)
                v = r.record(j,*args[0],7)
                self.assertEqual((v.checked,v.used,v.done),(start+4,start+5,start+6))
                self.assertEqual(v.accepted,lifetime>6)
                self.assertTrue(r.record(j,*args[1],11).accepted)
                r.finish(j,closure)
                key = (0,PREDICTION) if lifetime>6 else (-1,UNKNOWN)
                self.assertEqual(r.totals(),{key:7,(1,PREDICTION):11})

    def test_version_is_serialized_with_actual_write(self):
        r,c = self.primed()
        j,close,args = self.start(r,c,40,(0,0,1))
        self.probe(r,j)
        inside,requested,finished = Event(),Event(),Event()

        def during_write():
            inside.set()
            self.assertTrue(requested.wait(3))
            self.assertFalse(finished.is_set())

        def update():
            if inside.wait(3):
                requested.set()
                r.replace(r.frames[0],None)
                finished.set()

        c.callback = during_write
        worker = Thread(target=update,daemon=True)
        worker.start()
        self.assertTrue(r.record(j,*args[0],3).accepted)
        worker.join(3)
        self.assertTrue(finished.is_set())
        self.rejected(r.record(j,*args[1],5))
        self.assertTrue(r.record(j,*args[2],7).accepted)
        r.finish(j,close)
        self.assertEqual(r.totals(),{(0,PREDICTION):3,(-1,UNKNOWN):5,(1,PREDICTION):7})

    def test_group_order_repetitions_and_totals(self):
        r,c = self.primed()
        j,close,args = self.start(r,c,40,(0,))
        with self.assertRaises(ValueError):
            self.start(r,c,60)
        with self.assertRaises(ValueError):
            r.totals()
        self.probe(r,j)
        with self.assertRaises(ValueError):
            r.record(j,*args[0],-1)
        self.assertTrue(r.record(j,*args[0],11).accepted)
        with self.assertRaises(ValueError):
            r.record(j,*args[0],11)
        r.finish(j,close)
        with self.assertRaises(ValueError):
            r.finish(j,close)
        r.totals().clear()
        self.assertEqual(r.totals(),{(0,PREDICTION):11})
        r.close()
        with self.assertRaises(ValueError):
            self.start(r,c,60)


if __name__=="__main__":
    unittest.main()
