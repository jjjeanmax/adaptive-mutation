"""An unavailable forecast cannot relax the worker's accounting boundary."""
from unittest.mock import patch
import unittest

import test_phase_request_concurrent_receiver as trial
from phase_request_accounted_receiver import AccountedReceiver


class AccountedTests(trial.ConcurrentTests):
    def setUp(self):
        target = patch.object(trial, 'ConcurrentReceiver', AccountedReceiver)
        target.start()
        self.addCleanup(target.stop)

    def test_wrong_operand_or_frame_after_forecast(self):
        r, clock = self.primed()
        job, close, args = self.start(r, clock)
        self.probe(r, job)
        with self.assertRaises(ValueError):
            r.record(job, args[0][0], *args[1][1:], 9)
        for arg in args:
            self.assertTrue(r.record(job, *arg, 3).accepted)
        r.finish(job, close)
        self.assertEqual(sum(r.totals().values()), 6)

    def test_foreign_counts_while_reader_unavailable(self):
        hold = trial.Gate()
        r, clock = self.primed(hold)
        job, close, args = self.start(r, clock)
        self.assertTrue(hold.inside.wait(3))
        self.assertIsNone(r.probe(job))
        for bad in (('other', *args[0][1:]), (args[0][0], *args[1][1:]),
                    (args[0][0], args[0][1], args[1][2])):
            with self.assertRaises(ValueError):
                r.record(job, *bad, 37)
        self.rejected(r.record(job, *args[0], 11))
        with self.assertRaises(ValueError):
            r.finish(job, close)
        self.assertFalse(hold.timeout.is_set())
        self.rejected(r.record(job, *args[1], 13))
        hold.release.set()
        r.finish(job, close)
        self.assertEqual(r.totals(), {(-1, trial.UNKNOWN): 24})

    def test_malformed_intake_never_starts_reader(self):
        r, c = self.primed()
        for bad in ('duplicate', 'missing', 'other'):
            docs, samples, close, args = trial.group(r, 40)
            if bad == 'duplicate':
                docs[-1]['calls'][1]['token'] = args[0][0]
            elif bad == 'missing':
                samples.pop()
            else:
                samples[1] = (samples[1][0], samples[0][1], samples[1][2])
            with self.assertRaises(ValueError):
                r.submit(docs, samples, c.tick)
        job, close, args = self.start(r, c)
        for arg in args:
            self.rejected(r.record(job, *arg, 2))
        r.finish(job, close)
        self.assertEqual(r.totals(), {(-1, trial.UNKNOWN): 4})
