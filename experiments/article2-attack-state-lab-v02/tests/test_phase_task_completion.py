import unittest

from phase_request_change import Estimate
from phase_task_completion import ALL, CompletionObserver, Review, Task, Withdrawal


TASK = Task('service','session','version','scope','clock','operation')


class CompletionTest(unittest.TestCase):
    def test_missing_is_unknown_not_live_or_routine(self):
        monitor = CompletionObserver(TASK)
        for mask in range(1, ALL+1):
            self.assertEqual(monitor.review(TASK,mask,100), Review(mask,mask,'unknown',100))

    def test_notice_is_independent_of_requests_and_idempotent(self):
        monitor = CompletionObserver(TASK)
        self.assertEqual(monitor.finish(TASK,1,7), Withdrawal(TASK,1,7))
        self.assertIsNone(monitor.finish(TASK,1,8))
        self.assertEqual(monitor.withdrawal.available_ns,7)
        estimate = Estimate(raw=24, phases=8)
        self.assertEqual(monitor.review(TASK,estimate.phases,10), Review(8,ALL,'completed',10))
        self.assertEqual(estimate.phases,8)
        self.assertEqual(estimate.raw,24)

    def test_cutoff_is_strict_with_and_without_uncertainty(self):
        for error in (0,100000,1000000):
            monitor = CompletionObserver(TASK,margin_ns=error)
            self.assertEqual(monitor.review(TASK,9,10).status,'unknown')
            monitor.finish(TASK,2,12)
            cutoff = 12 + 2 * error
            self.assertEqual(monitor.review(TASK,9,cutoff).status,'unknown')
            self.assertEqual(monitor.review(TASK,9,cutoff+1).status,'completed')

    def test_never_resurrect_stale_task(self):
        monitor = CompletionObserver(TASK)
        monitor.finish(TASK,2,12)
        for mask in range(1,ALL+1):
            self.assertEqual(monitor.review(TASK,mask,13),Review(mask,ALL,'completed',13))
        with self.assertRaises(ValueError):
            monitor.review(TASK,2,12)

    def test_all_identity_fields_are_required(self):
        monitor = CompletionObserver(TASK)
        for field in TASK._fields:
            foreign = TASK._replace(**{field:'foreign'})
            self.assertIsNone(monitor.finish(foreign,5,20))
            self.assertEqual(monitor.review(foreign,8,7),Review(8,ALL,'unbound',7))
            self.assertEqual(monitor.review(TASK,8,7).status,'unknown')
            with self.assertRaises(ValueError):
                CompletionObserver(TASK._replace(**{field:''}))

    def test_invalid_times_and_phase_sets(self):
        monitor = CompletionObserver(TASK)
        for t in (True,0.5,-1,None):
            with self.assertRaises(ValueError):
                CompletionObserver(TASK,margin_ns=t)
            with self.assertRaises(ValueError):
                monitor.finish(TASK,t,20)
            with self.assertRaises(ValueError):
                monitor.review(TASK,1,t)
        with self.assertRaises(ValueError):
            monitor.finish(TASK,9,8)
        for value in (0,64,True,None):
            with self.assertRaises(ValueError):
                monitor.review(TASK,value,10)
        self.assertIsNone(monitor.withdrawal)
