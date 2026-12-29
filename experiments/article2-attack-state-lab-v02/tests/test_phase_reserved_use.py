import unittest

from phase_recipient_use import DUE, DIFFERENT, MATCH, UNKNOWN, Job, Viewed
from phase_reserved_use import Reservation, Trial, assess, permit


class ReservedUseTest(unittest.TestCase):
    def setUp(self):
        self.job = Job(1, 2, 3, 10, 4, (4, 5), (80, 90), False)
        self.token = Reservation(self.job, 7, 9, 5, 11, True)
        self.expected = ((0, 9), (0, 8))
        self.peer = Viewed(1, 2, 3, 7, 15, 5)
        self.rows = self.trials(self.token)
        self.result = assess(self.job, self.token, self.rows, self.expected, 14)

    @staticmethod
    def trials(token):
        return Trial(token, 0, 12, 0), Trial(token, 1, 13, 9)

    def test_delegated_owner_with_closed_reservation(self):
        self.assertEqual(self.result[2:], (MATCH, MATCH))
        for restrict in (True, False):
            self.assertTrue(permit(self.result, self.job, 7, self.peer, 9, 16,
                                   restrict=restrict))

    def test_open_reservation_is_only_conditional(self):
        token = self.token._replace(closed=False)
        result = assess(self.job, token, self.trials(token), self.expected, 14)
        self.assertEqual(result[2:], (MATCH, UNKNOWN))
        self.assertTrue(permit(result, self.job, 7, self.peer, 9, 16, restrict=False))
        self.assertFalse(permit(result, self.job, 7, self.peer, 9, 16, restrict=True))
        self.assertFalse(permit(result._replace(restricted=MATCH), self.job, 7,
                                self.peer, 9, 16, restrict=True))

    def test_ungranted_owner_cannot_be_authorised_by_matching_computation(self):
        for closed in (True, False):
            token = self.token._replace(owner=6, closed=closed)
            peer = self.peer._replace(value=6)
            result = assess(self.job, token, self.trials(token), self.expected, 14)
            self.assertEqual(result[2:], (DIFFERENT, DIFFERENT))
            self.assertFalse(permit(result, self.job, 7, peer, 9, 16, restrict=False))

    def test_second_trial_distinguishes_alternative_and_unseen_signature(self):
        for value, outcome in ((8, DIFFERENT), (10, UNKNOWN)):
            rows = self.rows[0], self.rows[1]._replace(number=value)
            result = assess(self.job, self.token, rows, self.expected, 14)
            self.assertEqual(result[2:], (outcome, outcome))
            self.assertFalse(permit(result, self.job, 7, self.peer, 9, 16, restrict=False))

    def test_tied_or_malformed_signatures_do_not_resolve(self):
        for expected in (((0, 9), (0, 9)), ((0, 9),), ((False, 9), (0, 8)),
                         ((0, 9), (0, -1)), None):
            result = assess(self.job, self.token, self.rows, expected, 14)
            self.assertEqual(result[2:], (UNKNOWN, UNKNOWN))

    def test_two_distinct_ordered_trials_strictly_inside_window(self):
        a, b = self.rows
        for rows in ((a,), (b, a), (a, a), (a._replace(received=11), b),
                     (a, b._replace(received=12)), (a, b._replace(received=14)),
                     (a, b._replace(index=True)), (a._replace(number=False), b)):
            result = assess(self.job, self.token, rows, self.expected, 14)
            self.assertEqual(result[2:], (UNKNOWN, UNKNOWN))

    def test_only_the_same_reservation_can_supply_trials(self):
        for change in (dict(serial=10), dict(owner=4), dict(channel=8), dict(closed=False),
                       dict(job=self.job._replace(version=4))):
            other = self.token._replace(**change)
            rows = self.rows[0], self.rows[1]._replace(token=other)
            result = assess(self.job, self.token, rows, self.expected, 14)
            self.assertEqual(result[2:], (UNKNOWN, UNKNOWN))

    def test_bad_or_expired_reservation(self):
        for change in (dict(serial=0), dict(owner=True), dict(channel=0), dict(closed=1),
                       dict(received=10), dict(received=14), dict(received=15),
                       dict(job=self.job._replace(generation=2))):
            token = self.token._replace(**change)
            self.assertIsNone(assess(self.job, token, self.trials(token), self.expected, 14))
        end = self.job.start + DUE
        self.assertIsNone(assess(self.job, self.token, self.rows, self.expected, end))
        self.assertTrue(permit(self.result, self.job, 7, self.peer, 9, end - 1, restrict=True))
        self.assertFalse(permit(self.result, self.job, 7, self.peer, 9, end, restrict=True))

    def test_peer_must_postdate_decision_and_precede_release(self):
        for received in (13, 14, 15, 16, 17):
            peer = self.peer._replace(received=received)
            self.assertEqual(permit(self.result, self.job, 7, peer, 9, 16, restrict=True),
                             14 < received < 16)

    def test_changed_peer_even_when_still_granted(self):
        for peer in (None, self.peer._replace(value=4), self.peer._replace(channel=8),
                     self.peer._replace(value=6), self.peer._replace(generation=2),
                     self.peer._replace(version=4), self.peer._replace(document=4)):
            for restrict in (True, False):
                self.assertFalse(permit(self.result, self.job, 7, peer, 9, 16,
                                        restrict=restrict))

    def test_current_grants_serial_and_channel_must_still_match(self):
        for change in (dict(recipients=(4,)), dict(generation=2), dict(primary=5)):
            job = self.job._replace(**change)
            self.assertFalse(permit(self.result, job, 7, self.peer, 9, 16, restrict=True))
        self.assertFalse(permit(self.result, self.job, 7, self.peer, 10, 16, restrict=True))
        self.assertFalse(permit(self.result, self.job, 8, self.peer._replace(channel=8),
                                9, 16, restrict=False))
        self.assertFalse(permit(self.result, self.job, 7, self.peer, 9, 16, restrict=1))
        self.assertFalse(permit(None, self.job, 7, self.peer, 9, 16, restrict=False))
