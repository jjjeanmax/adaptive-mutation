"""Deadline semantics are checked against the measured clock, not timer expiry."""
import types
import unittest
from online import wait_until


class CommonClockDeadlines(unittest.TestCase):
    def test_observation_boundary_rechecked_after_early_wakeup(self):
        measured=[0.0]
        class EarlyWake:
            def __init__(self):self.calls=0
            def is_set(self):return False
            def wait(self,timeout):
                self.calls+=1
                if self.calls==1:
                    measured[0]=0.094  # timer expired before coarse common clock
                else:
                    measured[0]+=timeout
                return False
        event=EarlyWake()
        self.assertTrue(wait_until(event,lambda:measured[0],.1))
        self.assertGreaterEqual(measured[0],.1)
        self.assertEqual(event.calls,2)

    def test_wait_stops_on_cancellation(self):
        event=types.SimpleNamespace(is_set=lambda:False,wait=lambda timeout:True)
        self.assertFalse(wait_until(event,lambda:0.0,.1))

    def test_already_cancelled_wait_does_not_process_elapsed_boundary(self):
        event=types.SimpleNamespace(is_set=lambda:True)
        self.assertFalse(wait_until(event,lambda:1.0,.1))


if __name__=='__main__':unittest.main()
