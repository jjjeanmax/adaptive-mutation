import unittest

from phase_recipient_use import (
    ALL, DIFFERENT, DUE, MATCH, NAMES, UNKNOWN,
    Job, Viewed, admit, issue, predict, release, widen,
)


class RecipientTest(unittest.TestCase):
    def setUp(self):
        self.job = Job(1, 2, 3, 10, 4, (4, 5), (80, 90), True)
        self.channel = 7
        self.peer = Viewed(1, 2, 3, 7, 11, 4)
        self.total = Viewed(1, 2, 3, 7, 12, 80)
        self.decision = predict(self.job, self.channel, self.peer, self.total, 13)
        self.issued = issue(self.job, self.channel, self.peer, self.total, 13)

    def test_delegation_differs_from_primary_only(self):
        self.assertEqual(self.decision, (MATCH,) * len(NAMES))
        peer = self.peer._replace(value=5)
        result = predict(self.job, 7, peer, self.total, 13)
        self.assertEqual(result, (MATCH, DIFFERENT, MATCH, MATCH, MATCH, MATCH))
        decision = issue(self.job, 7, peer, self.total, 13)
        self.assertTrue(release('joint_final', decision, self.job, 7,
                                peer._replace(received=14), 15))

    def test_prior_use_is_not_proof_of_immutability(self):
        job = self.job._replace(fixed=False)
        self.assertEqual(predict(job, 7, self.peer, self.total, 13),
                         (MATCH, MATCH, MATCH, MATCH, MATCH, UNKNOWN))

    def test_ambiguous_or_unrecognised_totals(self):
        for totals in ((80, 80), (81, 82)):
            job = self.job._replace(totals=totals)
            self.assertEqual(predict(job, 7, self.peer, self.total, 13)[2:],
                             (MATCH, UNKNOWN, UNKNOWN, UNKNOWN))

    def test_zero_total_is_valid_but_zero_recipient_is_absent(self):
        job = self.job._replace(totals=(0, 90))
        result = predict(job, 7, self.peer._replace(value=0),
                         self.total._replace(value=0), 13)
        self.assertEqual(result, (MATCH, UNKNOWN, UNKNOWN, MATCH, UNKNOWN, UNKNOWN))

    def test_either_explicit_mismatch_prevents_joint_match(self):
        for peer, total in ((self.peer._replace(value=6), None),
                            (None, self.total._replace(value=90))):
            decision = predict(self.job, 7, peer, total, 13)
            self.assertEqual(decision[4:], (DIFFERENT, DIFFERENT))

    def test_wrong_binding_and_unavailable_times(self):
        for change in (dict(generation=2), dict(document=6), dict(version=2),
                       dict(channel=8), dict(received=10), dict(received=13),
                       dict(received=14), dict(channel=True)):
            with self.subTest(change=change):
                result = predict(self.job, 7, self.peer._replace(**change),
                                 self.total._replace(**change), 13)
                self.assertEqual(result, (MATCH,) + (UNKNOWN,) * 5)

    def test_deadline_is_measured_from_job_start(self):
        last = self.job.start + DUE - 1
        self.assertEqual(predict(self.job, 7, self.peer, self.total, last), self.decision)
        for now in (self.job.start, last + 1):
            self.assertEqual(predict(self.job, 7, self.peer, self.total, now),
                             (UNKNOWN,) * len(NAMES))
            for mode in ('granted', 'joint', 'joint_final'):
                self.assertFalse(release(mode, self.issued, self.job, 7, self.peer, now))

    def test_malformed_job_and_decisions(self):
        for change in (dict(primary=8), dict(recipients=(4, 4)), dict(fixed=1),
                       dict(generation=True), dict(totals=(80,)), dict(version=0)):
            job = self.job._replace(**change)
            self.assertEqual(predict(job, 7, self.peer, self.total, 13),
                             (UNKNOWN,) * len(NAMES))
            self.assertFalse(admit('joint', self.decision, job, 7, self.peer, 14))
        for bad in (None, self.decision[:-1], (True,) * 6, (2,) * 6):
            self.assertFalse(admit('granted', bad, self.job, 7, self.peer, 14))
        self.assertFalse(admit('bad', self.decision, self.job, 7, self.peer, 14))

    def test_lost_connection_or_recipient_switch_on_same_channel(self):
        for current in (None, self.peer._replace(value=6, received=14),
                        self.peer._replace(generation=2, received=14),
                        self.peer._replace(received=15)):
            for mode in ('observe', 'granted', 'joint'):
                self.assertTrue(release(mode, self.issued, self.job, 7, current, 15))
            self.assertFalse(release('joint_final', self.issued, self.job, 7, current, 15))

    def test_strict_order_of_forecast_measurement_and_release(self):
        self.assertEqual(self.issued.view, self.decision)
        for at in (11, 12, 13, 14, 15, 16):
            current = self.peer._replace(received=at)
            self.assertEqual(release('joint_final', self.issued, self.job, 7, current, 15),
                             13 < at < 15)
        for now in (12, 13):
            self.assertFalse(release('joint', self.issued, self.job, 7, None, now))

    def test_frozen_forecast_bound_to_generation_and_grants(self):
        for change in (dict(generation=2), dict(document=6), dict(version=2),
                       dict(recipients=(4,)), dict(totals=(90, 80)), dict(fixed=False)):
            job = self.job._replace(**change)
            current = Viewed(*job[:3], 7, 14, 4)
            for mode in ('granted', 'joint', 'joint_final'):
                self.assertFalse(release(mode, self.issued, job, 7, current, 15))
        for bad in (self.decision, self.issued._replace(channel=0),
                    self.issued._replace(cut=10), self.issued._replace(view=(1,))):
            self.assertFalse(release('joint', bad, self.job, 7, None, 15))

    def test_rebinding_requires_mutable_channel_and_matching_fresh_view(self):
        current = self.peer._replace(channel=8, received=14, value=5)
        for mode in ('granted', 'joint', 'joint_final'):
            self.assertFalse(release(mode, self.issued, self.job, 8, current, 15))
        job = self.job._replace(fixed=False)
        decision = issue(job, 7, self.peer, self.total, 13)
        self.assertTrue(release('joint_final', decision, job, 8, current, 15))
        self.assertFalse(release('joint_final', decision, job, 7, current, 15))
        self.assertFalse(release('joint_final', decision, job, 8, current._replace(value=6), 15))

    def test_recipient_check_alone_cannot_detect_changed_processing(self):
        job = self.job._replace(fixed=False)
        before = issue(job, 7, self.peer, self.total, 13)
        current = self.peer._replace(received=14)
        changed = self.total._replace(received=14, value=90)
        after = issue(job, 7, current, changed, 15)
        self.assertEqual(after.view[3:], (DIFFERENT, DIFFERENT, UNKNOWN))
        fresh = current._replace(received=16)
        self.assertTrue(release('joint_final', before, job, 7, fresh, 17))
        self.assertFalse(release('joint_final', after, job, 7, fresh, 17))
        self.assertTrue(release('granted', after, job, 7, fresh, 17))

    def test_widen_preserves_original_phase_and_only_adds_q0_on_match(self):
        self.assertEqual(ALL, 63)
        for code in range(6):
            self.assertEqual(widen(code, MATCH), (1 << code) | 1)
            for evidence in (DIFFERENT, UNKNOWN):
                self.assertEqual(widen(code, evidence), 1 << code)
        for code, evidence in ((6, MATCH), (6, DIFFERENT), (-1, UNKNOWN),
                               (True, MATCH), (4, True), (2, 9)):
            self.assertEqual(widen(code, evidence), ALL)
