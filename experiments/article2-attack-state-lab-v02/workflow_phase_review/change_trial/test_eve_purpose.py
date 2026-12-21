from unittest import TestCase
from . import eve_purpose as p
from ..task_purpose import permits_test_part


class EarlyUseTests(TestCase):
    def setUp(self):
        self.req = dict(session='s', task='t', operation='o', consumer='c', ticket='k', resource='file')
        self.reserve = dict(consumer='c', ticket='k', stream='count')
        self.probe = dict(self.req, challenge='ch', allocated=False, local_ns=24, seq=1)

    def estimate(self, receipt=None, tick=100, challenge='ch'):
        return p.judge(self.req, self.reserve, self.probe if receipt is None else receipt,
                       challenge, 10, 20, 35, 40, tick)

    def test_conflict_does_not_authorize_or_claim_incident(self):
        row = self.estimate(dict(self.probe, allocated=True))
        self.assertEqual(len(row['phases']), 6)
        self.assertEqual(row['methods']['agreement']['reason'], 'contradiction')
        self.assertFalse(permits_test_part(row, self.req, 'agreement', 103, 120, 115))

    def test_unavailable_reservation_does_not_imply_use_or_attack(self):
        self.reserve = None
        row = self.estimate()
        self.assertIsNone(row['methods']['agreement']['use'])
        self.assertFalse(permits_test_part(row, self.req, 'allocation', 103, 120, 115))
        self.assertFalse(row['automatic_defender_action_authorized'])

    def test_deadlines_and_rebinding(self):
        row = self.estimate()
        self.assertTrue(permits_test_part(row, self.req, 'agreement', 103, 120, 115))
        self.assertFalse(permits_test_part(row, self.req, 'agreement', 120, 120, 121))
        self.assertFalse(permits_test_part(row, self.req, 'agreement', 103, 120, 10+p.TTL))
        for key in self.req:
            other = dict(self.req, **{key: 'foreign'})
            self.assertFalse(permits_test_part(row, other, 'agreement', 103, 120, 115))
            self.assertIsNone(self.estimate(dict(self.probe, **{key: 'x'}))['methods']['agreement']['use'])

    def test_availability_and_nonce(self):
        for row in (self.estimate(tick=40), self.estimate(challenge='other'), self.estimate(tick=10+p.TTL)):
            self.assertIsNone(row['methods']['agreement']['use'])

    def test_equal_observations_can_be_wrong(self):
        self.reserve['stream'] = 'buffer'
        row = self.estimate(dict(self.probe, allocated=True))
        self.assertEqual(row['methods']['agreement']['use'], 'retain')
        self.assertEqual(row['incident_context'], 'unverified')
        self.assertEqual(len(row['phases']), 6)

    def test_schedule(self):
        self.assertEqual(len(set(p.schedule())), 96)
        self.assertEqual(len(list(p.schedule())), 96)
