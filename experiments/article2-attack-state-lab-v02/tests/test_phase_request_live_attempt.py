import unittest

from phase_request_history import ALL, LIMIT
from phase_request_once import Work, Receipt
from phase_request_owner_revision import Grant, select
from phase_request_live_attempt import PendingUse


class UseAfterRestart(unittest.TestCase):
    def setUp(self):
        self.attempt = object()
        self.job = Work('s', 'a', 1, 'read', 0, 4)
        self.initial = Grant(self.job, 'out', 1, True)
        self.receipt = Receipt(self.job, 10, 11, 3)

    def ticket(self):
        return PendingUse(self.attempt, self.initial, 10, self.receipt)

    def test_running_and_replay(self):
        for mask in range(1, ALL+1):
            self.receipt = self.receipt._replace(phases=mask)
            ticket = self.ticket()
            actual = ticket.take(self.initial, self.attempt, 12, trusted=True)
            self.assertTrue(actual.current)
            self.assertEqual(actual.phases, mask)
            self.assertFalse(ticket.take(self.initial, self.attempt, 13, trusted=True).current)

    def test_stale_copy(self):
        self.assertTrue(select(self.job, 10, self.receipt, self.initial,
                               self.initial, 12, trusted=True).current)
        for instance in (None, object(), 1, 'attempt'):
            ticket = self.ticket()
            outcome = ticket.take(self.initial, instance, 12, trusted=True)
            self.assertFalse(outcome.current)
            self.assertEqual(outcome.phases, ALL)
            self.assertFalse(ticket.take(self.initial, self.attempt, 13, trusted=True).current)

    def test_source_deadline_and_grant(self):
        for grant in (None, self.initial._replace(present=False),
                      self.initial._replace(generation=2), self.initial._replace(target='new'),
                      self.initial._replace(work=self.job._replace(task='b'))):
            self.assertFalse(self.ticket().take(grant, self.attempt, 12, trusted=True).current)
        self.assertFalse(self.ticket().take(self.initial, self.attempt, 12).current)
        for tick in (11, 10 + LIMIT, True):
            self.assertFalse(self.ticket().take(self.initial, self.attempt, tick, trusted=True).current)

    def test_malformed_and_other_task(self):
        for job in (self.job._replace(task='b'), self.job._replace(version=True)):
            self.receipt = self.receipt._replace(work=job)
            self.assertFalse(self.ticket().take(self.initial, self.attempt, 12, trusted=True).current)
        for attempt in (None, 42, 'serialized'):
            ticket = PendingUse(attempt, self.initial, 10, self.receipt)
            self.assertEqual(ticket.take(self.initial, attempt, 12, trusted=True).reason, 'no_ticket')
