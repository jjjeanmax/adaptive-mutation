from copy import deepcopy
from unittest import TestCase

from . import eve_blind_score as report, eve_blind as live
from ..task_accumulation import infer
from ..relation import PHASES


class BlindTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = report.load()
        cls.r = cls.data['predictions'][0]
        token = cls.r['operation']
        cls.job = {k:cls.r[k] for k in live.SCOPE}
        items = [c for c in cls.data['calls'] if c['reply'].get('operation')==token]
        cls.prefix = [items[1:3],items[3:5]]

    def test_blind_replay(self):
        actual = report.score(self.data)
        self.assertEqual(actual['blocks']['mixed']['methods']['hypothesis']['all']['wrong'],32)
        self.assertEqual(actual['blocks']['equal']['methods']['hypothesis']['per_phase']['q0']['excluded'],64)
        for block in actual['blocks'].values():
            self.assertEqual(block['methods']['defensive']['all']['ambiguous'],128)
            self.assertEqual(block['methods']['hypothesis']['per_phase']['q1']['status'],'not_evaluable')
            self.assertIsNone(block['methods']['oracle_after_disclosure']['all']['current_correct'])

    def test_mismatch_and_future(self):
        def evaluate(events):
            return infer(self.job,events,self.r['tick_ns'],live.s.TTL)
        self.assertEqual(evaluate(self.prefix),self.r['estimate'])
        for key,value in [('task','another'),('operation','wrong'),('version',True),
                          ('sha256',''),('measured_bytes',1),('part',1),
                          ('nonce',self.prefix[0][1]['reply']['nonce'])]:
            events = deepcopy(self.prefix)
            events[1][1]['reply'][key] = value
            self.assertEqual(evaluate(events)['hypothesis'],list(PHASES))
        events = deepcopy(self.prefix)
        events[1][1]['arrived_ns'] = self.r['tick_ns']
        for view in (events,self.prefix[:1],self.prefix[::-1],self.prefix+[self.prefix[0]],None):
            self.assertEqual(evaluate(view)['hypothesis'],list(PHASES))

    def test_private_bits_never_enter_prediction(self):
        jobs = deepcopy(self.data['public']['jobs'])
        jobs[0]['bits'] = [1,1,1,1]
        with self.assertRaises(ValueError):
            live.enroll(jobs)
        row = dict(self.r,estimate=dict(self.r['estimate'],hypothesis=['q1']))
        with self.assertRaisesRegex(ValueError,'forecast mismatch'):
            report.reproduce(self.data['public'],self.data['calls'],self.data['reader'],self.data['journal'],
                             [row],self.data['frozen'])

    def test_threshold_uses_counts(self):
        right = dict(label='q0',hypothesis=['q0'],in_time=True)
        wrong = dict(right,hypothesis=['q3'])
        late = dict(right,in_time=False)
        def status(n,m):
            return report.metric([right]*(20-n-m)+[wrong]*n+[late]*m,'hypothesis')['status']
        self.assertEqual(status(1,3),'meets_descriptive_targets')
        self.assertEqual(status(1,4),'criteria_not_met')
        self.assertEqual(status(2,0),'criteria_not_met')
