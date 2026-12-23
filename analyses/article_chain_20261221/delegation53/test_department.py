"""Source-specific failures, chronology, secondary consensus, and application."""
from copy import deepcopy
import json
import unittest

import launch53
import driver53
from workflow_phase_review.task_department import estimate, stamp, usable


class RequestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = launch53.HERE.parent/'mandate52'/'internal'
        with (source/'events.jsonl').open() as ev, (source/'received.jsonl').open() as rc:
            for a,b in zip(ev,rc):
                row, receipt = json.loads(a), json.loads(b)
                data, res = row['obs'], row['result']
                plan = res['need']['plan']
                if (receipt['accepted'] and res['reply']['answer']['phases'] == ['q0']
                        and res['review']['doc'] == data['assignment']
                        and plan and res['need']['hold']
                        and res['review']['doc']['allowed'] == res['need']['hold']['account']
                        and plan['at'] > data['begin']+3 and res['need']['at'] < res['review']['at']):
                    cls.sample = data,res,receipt
                    return
            raise AssertionError('missing clean sample')

    def setUp(self):
        data, res, rc = deepcopy(self.sample)
        self.d = data
        self.review, self.effect = res['review'], res['effect']
        self.need, self.tick = res['need'], res['reply']['answer']['tick']
        doc = data['assignment']
        a = doc['allowed']
        b, = set(doc['accounts']) - {a}
        scope = {k:doc[k] for k in ('key','part','path','accounts')}
        self.reg = dict(scope,at=data['begin']+1,bindings=[['one',a],['two',b]])
        self.req = dict(scope,at=data['begin']+2,department='one')
        self.source = dict(at=res['need']['at'], register=self.reg, register_hash=stamp(self.reg),
                           request=self.req,request_hash=stamp(self.req))
        self.args = (data,self.review,self.effect,self.need,self.source)
        self.rc = rc

    def get(self, raw=False, exercise=True):
        return estimate(*self.args,self.tick,exercise=exercise,raw=raw)

    def use(self, final=None):
        rc = self.rc
        if final is None:
            final = dict(self.source,at=rc['final_need']['at'])
        return usable(*self.args,self.get(),rc['received'],rc['last'],rc['final_need'],final,rc['use'])

    def test_schedule(self):
        self.assertEqual(len(driver53.CASES),32)
        self.assertEqual(len(driver53.grid()),2560)
        self.assertEqual(len({stamp(x) for x in driver53.grid()}),2560)

    def test_separate_interpretation_and_public_fallback(self):
        self.assertEqual(self.get()['phases'],['q0'])
        self.assertEqual(self.get()['reason'],'registered')
        self.assertTrue(self.use())
        self.req['department'] = 'two'
        self.source['request_hash'] = stamp(self.req)
        self.assertNotIn('q0', self.get()['phases'])
        self.assertIn('q0', self.get(exercise=False)['phases'])
        self.assertFalse(self.get()['automatic_defender_action_authorized'])

    def test_partial_corruption_does_not_override_consensus(self):
        self.req['department'] = 'two'
        self.assertNotIn('q0', self.get(raw=True)['phases'])
        self.assertEqual(self.get()['reason'],'derived_only')
        self.assertEqual(self.get()['phases'],['q0'])
        self.need['hold']['units'] += 1
        self.assertGreater(len(self.get()['phases']),1)
        self.assertFalse(self.use())

    def test_wrong_version_or_changed_scope_even_with_matching_receipt(self):
        self.need['plan'] = None
        for field in ('part','path','accounts','key','at','department'):
            with self.subTest(field=field):
                self.source['request'] = dict(self.req, **{field:self.tick})
                self.source['request_hash'] = stamp(self.source['request'])
                self.assertGreater(len(self.get()['phases']),1)

    def test_nonbijective_or_late_directory(self):
        self.need['hold'] = None
        self.reg['at'] = self.req['at']
        self.source['register_hash'] = stamp(self.reg)
        self.assertGreater(len(self.get()['phases']),1)
        self.reg['at'] -= 1
        self.reg['bindings'][1][0] = 'one'
        self.source['register_hash'] = stamp(self.reg)
        self.assertGreater(len(self.get()['phases']),1)

    def test_unavailable_fact_and_decision_time(self):
        self.source['at'] = self.tick
        self.assertGreater(len(self.get()['phases']),1)
        self.source['at'] = self.need['at']
        self.effect['key'] = []
        self.assertGreater(len(self.get()['phases']),1)

    def test_changed_authority_or_future_item_at_consumer(self):
        later = dict(self.source,at=self.rc['final_need']['at'],request=None)
        self.assertFalse(self.use(later))
        self.assertFalse(self.use(dict(self.source,at=self.rc['use'])))
        self.assertTrue(self.use())

    def test_no_live_order(self):
        self.review['revoked'] = True
        self.assertGreater(len(self.get()['phases']),1)
        self.assertFalse(self.use())
