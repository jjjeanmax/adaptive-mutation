"""Boundary checks with the original recorded prefix and controlled changes."""
import copy
import json
import unittest

import launch51
import driver51 as live
from workflow_phase_review.task_verified_use import estimate, still_current
from workflow_phase_review.task_effect import LIMIT


class TestVerified(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        guest = launch51.HERE/'internal'
        with (guest/'events.jsonl').open() as events, (guest/'received.jsonl').open() as receipts:
            for a,b in zip(events,receipts):
                item, rcpt = json.loads(a), json.loads(b)
                data, result = item['obs'], item['result']
                if rcpt['accepted'] and result['review']['doc'] == data['assignment']:
                    cls.sample = data,result,rcpt
                    return
            raise AssertionError('missing accepted observation')

    def setUp(self):
        self.data,result,self.rcpt = copy.deepcopy(self.sample)
        self.review,self.effect = result['review'],result['effect']
        self.answer = result['reply']['answer']
        self.tick = self.answer['tick']

    def verified(self):
        return estimate(self.data,self.review,self.effect,self.tick,exercise=True)['phases']

    def accept(self):
        rc = self.rcpt
        return still_current(self.data,self.review,self.effect,self.answer,rc['received'],
                             rc['last'],rc['use'])

    def test_deadline_is_exclusive(self):
        self.assertTrue(self.accept())
        self.rcpt['use'] = self.data['begin']+LIMIT
        self.assertFalse(self.accept())
        self.tick = self.rcpt['use']
        self.assertEqual(len(self.verified()),6)

    def test_receipt_requires_same_call_and_owner(self):
        for key in ('part','key','path','receipt','payload'):
            with self.subTest(key=key):
                original = self.effect[key]
                self.effect[key] = None
                self.assertGreater(len(self.verified()),1)
                self.assertFalse(self.accept())
                self.effect[key] = original

    def test_missing_and_future_sources(self):
        for source in (self.review,self.effect):
            original = source['at']
            for stamp in (self.tick, self.tick+1, self.data['begin'], True):
                source['at'] = stamp
                self.assertGreater(len(self.verified()),1)
            source['at'] = original
        self.review = None
        self.assertFalse(self.accept())
        self.assertGreater(len(self.verified()),1)

    def test_unavailable_contradiction(self):
        self.rcpt['last']['revoked'] = True
        self.assertEqual(self.verified(),self.answer['phases'])
        self.assertFalse(self.accept())
        self.review['revoked'] = True
        self.assertGreater(len(self.verified()),1)

    def test_copy_can_be_repaired_but_cannot_grant_authority(self):
        copy_doc = self.data['assignment']
        copy_doc['allowed'], = set(copy_doc['accounts']) - {copy_doc['allowed']}
        self.assertEqual(self.verified(),self.answer['phases'])
        actual = estimate(self.data,self.review,self.effect,self.tick)
        self.assertIn('q0',actual['phases'])
        self.assertGreater(len(actual['phases']),1)
        self.assertFalse(actual['automatic_defender_action_authorized'])
        self.review['doc']['allowed'] = copy_doc['allowed']
        self.assertNotEqual(self.verified(), self.answer['phases'])
        self.assertFalse(self.accept())

    def test_cannot_reuse_old_confirmation(self):
        self.rcpt['last']['at'] = self.review['at']
        self.assertFalse(self.accept())
        self.rcpt['last']['at'] = self.rcpt['use']
        self.assertFalse(self.accept())
        self.rcpt['last']['at'] = self.rcpt['received']
        self.rcpt['last']['doc']['receipt'] = 'another'
        self.assertFalse(self.accept())
