from copy import deepcopy
from unittest import TestCase

from . import eve_slot_score as score, eve_slot as trial
from ..relation import PHASES


class SlotTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = score.load()
        cls.r = cls.data['predictions'][0]
        events = [c for c in cls.data['calls'] if c['reply'].get('operation')==cls.r['operation']]
        cls.identity = {k:cls.r[k] for k in trial.blind.SCOPE}
        cls.grant = events[1]
        cls.prefix = [events[2:4],events[4:6]]

    def predict(self, grant, prefix):
        return trial.predict(self.identity,prefix,grant,self.r['tick_ns'],trial.blind.s.TTL)

    def test_only_declared_slot_matters(self):
        grant = deepcopy(self.grant)
        grant['reply']['alternate'] = 'another'
        estimate = self.predict(grant,self.prefix)
        self.assertEqual(estimate,self.r['estimate'])
        self.assertFalse(estimate['automatic_defender_action_authorized'])
        self.assertEqual(estimate['phases'],list(PHASES))
        grant['reply']['task'] = 'other'
        self.assertEqual(self.predict(grant,self.prefix)['slot_hypothesis'],list(PHASES))

    def test_partial_or_late_scope(self):
        prefix = deepcopy(self.prefix)
        prefix[1][1]['reply']['slot'] = 'new'
        self.assertEqual(self.predict(self.grant,prefix)['destination'],'unverified_destination')
        late = dict(self.grant,arrived_ns=self.prefix[0][0]['sent_ns'])
        self.assertEqual(self.predict(late,self.prefix)['destination'],'unverified_destination')

    def test_timely_count_excludes_two_correlated_late_predictions(self):
        report = score.score(self.data)
        self.assertEqual(len(report['late']),2)
        self.assertEqual({r['longest_call_line'] for r in report['late']},{121})
        methods = report['blocks']['direct']['methods']
        self.assertEqual(methods['slot_hypothesis']['all']['current_correct'],126)
        self.assertEqual(methods['hypothesis']['all']['current_correct'],62)
        self.assertEqual(report['blocks']['mixed']['same_task_comparison']['loss'],19)
        self.assertEqual(report['blocks']['equal']['same_task_comparison']['loss'],64)

    def test_tampered_registry(self):
        data = dict(self.data)
        data['permissions'] = list(data['permissions'])
        data['permissions'][0] = dict(data['permissions'][0],approved='another')
        with self.assertRaisesRegex(ValueError,'wrong call'):
            score.score(data)
