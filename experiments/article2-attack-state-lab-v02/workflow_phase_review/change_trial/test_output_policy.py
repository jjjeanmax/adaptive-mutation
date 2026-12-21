"""Causal observation tests and comparison of actual, paired deliveries."""
from copy import deepcopy
import unittest

from . import eve_output_score as score
from ..task_recipient import decide, last_part


class TestRecipients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = score.load('b')

    def test_blind_replay_requires_no_labels(self):
        data = {k:v for k,v in self.data.items() if k!='truth'}
        rows = score.replay(data,score.trial.BLOCKS['b'])
        self.assertEqual(len(rows),324)
        self.assertTrue(all('label' not in row and row['immediate']==['q0'] and len(row['cautious'])==3
                            and not row['automatic_defender_action_authorized'] for row in rows))

    def test_corrupt_prediction_or_file(self):
        for key in ('predictions','filter_final'):
            log = deepcopy(self.data[key])
            if key=='predictions':
                log[0]['estimate']['phases'] = ['q0']
            else:
                log[0]['products'][0][1] = '00'
            with self.assertRaises(ValueError):
                score.replay({**self.data,key:log},score.trial.BLOCKS['b'])

    def test_invalid_freshness_or_scope(self):
        grant = self.data['grants'][0]
        ident = {k:grant[k] for k in score.trial.blind.SCOPE}
        def select(peer):
            return [r for r in self.data['calls'] if r['peer']==peer
                    and r['reply'].get('operation')==ident['operation']
                    and r['reply'].get('op','deliver')=='deliver']
        events = list(zip(select('reader'),select('open')))[:2]
        t = self.data['predictions'][0]['tick_ns']
        valid = decide(ident,grant,events,t,score.trial.s.TTL)
        self.assertTrue(valid['valid'])
        for g,ev,now in [(grant,events,events[-1][1]['arrived_ns']),
                         (dict(grant,task='other'),events,t),
                         (grant,events[:1],t),(dict(grant,mirror=1),events,t)]:
            answer = decide(ident,g,ev,now,score.trial.s.TTL)
            self.assertFalse(answer['valid'])
            self.assertEqual(len(answer['phases']),6)

    def test_deferred_policy_cannot_change_predictions(self):
        raw = bytes(range(128,192))
        items = [['p',bytes(v for v in raw if v%16<4).hex()],['s',raw.hex()]]
        g = dict(primary='p',second='s',mirror=False,width=4)
        p = dict(valid=True,deviation=False,second=None)
        for arm in ('count','deviation','open'):
            self.assertEqual(last_part(arm,p,raw,items,g),items)
        self.assertEqual(last_part('filter',p,raw,items,g),items[:1])
        self.assertEqual(last_part('filter',p,raw,items,dict(g,mirror=True)),items[:1])
        self.assertEqual(p,dict(valid=True,deviation=False,second=None))
        with self.assertRaises(ValueError):
            last_part('filter',p,raw,[items[0],['s','00'*64]],g)
