"""One-fault corrections, shared failure and termination at the consumer."""
from copy import deepcopy
import json
import unittest

import launch52
from workflow_phase_review.task_need import estimate, usable
from workflow_phase_review.task_effect import LIMIT


class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        where = launch52.HERE.parent/'authority51'/'internal'
        with (where/'events.jsonl').open() as events, (where/'received.jsonl').open() as receipts:
            for a,b in zip(events,receipts):
                item, rcpt = json.loads(a), json.loads(b)
                data, result = item['obs'], item['result']
                if rcpt['accepted'] and result['review']['doc'] == data['assignment'] and (
                        result['reply']['answer']['phases'] == ['q0']):
                    cls.sample = data,result,rcpt
                    return
            raise AssertionError('missing record')

    def setUp(self):
        self.data, res, self.rc = deepcopy(self.sample)
        self.review,self.effect = res['review'],res['effect']
        self.tick = res['reply']['answer']['tick']
        d = self.review['doc']
        scope = {k:d[k] for k in ('key','part','path','accounts')}
        self.a = d['allowed']
        self.b, = set(d['accounts']) - {self.a}
        self.need = dict(plan=dict(scope,stock=[[self.a,8,10],[self.b,12,10]],at=d['at']-2),
                         hold=dict(scope,account=self.a,units=2,revoked=False,at=d['at']-1),
                         at=self.effect['at'])

    def get(self, exercise=True):
        return estimate(self.data,self.review,self.effect,self.need,self.tick,exercise=exercise)

    def use(self, final=None):
        rc = self.rc
        if final is None:
            final = dict(self.need,at=rc['received'])
        return usable(self.data,self.review,self.effect,self.need,self.get(),
                      rc['received'],rc['last'],final,rc['use'])

    def test_owner_duplicated_is_only_one_vote(self):
        self.review['doc']['allowed'] = self.data['assignment']['allowed'] = self.b
        self.rc['last']['doc']['allowed'] = self.b
        self.assertEqual(self.get()['phases'],['q0'])
        self.assertTrue(self.use())
        self.need['hold'] = None
        self.assertGreater(len(self.get()['phases']),1)
        self.assertFalse(self.use())

    def test_foreign_hold_cannot_break_tie(self):
        self.need['plan']['stock'] = [[self.b,8,10],[self.a,12,10]]
        self.need['hold']['key'] = self.data['key'][:-1]+[self.data['key'][-1]+1]
        self.assertGreater(len(self.get()['phases']),1)

    def test_two_wrong_sources_defeat_majority_only_in_exercise(self):
        self.need['plan']['stock'] = [[self.b,8,10],[self.a,12,10]]
        self.need['hold']['account'] = self.b
        self.assertNotIn('q0', self.get()['phases'])
        self.assertIn('q0', self.get(False)['phases'])
        self.assertFalse(self.get()['automatic_defender_action_authorized'])

    def test_hold_cancelled_or_dropped_at_use(self):
        self.assertTrue(self.use())
        self.assertFalse(self.use(dict(self.need,at=self.rc['received'],hold=None)))
        self.need['hold']['revoked'] = True
        self.assertFalse(self.use())

    def test_expiry_and_unknown_source(self):
        self.need['at'] = self.tick
        self.assertGreater(len(self.get()['phases']),1)
        self.need['at'] = self.effect['at']
        self.review = None
        self.assertGreater(len(self.get()['phases']),1)
        self.rc['use'] = self.data['begin']+LIMIT
        self.assertFalse(self.use())

    def test_receiver_has_to_match(self):
        self.effect['part'] = 3
        self.assertGreater(len(self.get()['phases']),1)
        self.assertFalse(self.use())
