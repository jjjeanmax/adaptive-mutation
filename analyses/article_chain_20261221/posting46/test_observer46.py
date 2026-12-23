"""Fault controls against a separately recorded, complete prefix."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

import launch46
from common45 import AGE
from observer46 import predict


class PrefixTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = Path(__file__).parent/'internal'
        plan = json.loads((folder/'grid.json').read_bytes())
        cls.example = {}
        for i,raw in enumerate((folder/'issued.jsonl').read_bytes().splitlines()):
            j,old,apart,flip,fault,first = plan[i//2]
            if old==fault=='clean' and not apart and not flip:
                cls.example[j,first^(i%2)] = json.loads(raw)
        assert len(cls.example)==10

    def test_role_pairs_same_operands(self):
        for j in range(1,6):
            a,b = [self.example[j,m] for m in (0,1)]
            self.assertEqual(a['input']['obs']['work']['page'],b['input']['obs']['work']['page'])
            for row,truth in [(a,'q0'),(b,'q'+str(j))]:
                data,tick = row['input'],row['result']['tick']
                for active in (False,True,1):
                    result = predict(data,tick,exercise=active)
                    self.assertIs(result['automatic_defender_action_authorized'],False)
                    self.assertEqual(result['answers']['recipient'],
                                     [truth] if active is True else ['q0','q'+str(j)])

    def test_invalid_key_binding_time_and_contents(self):
        row = self.example[2,1]
        tick = row['result']['tick']
        for field in ('need','reserve'):
            for i in range(7):
                data = deepcopy(row['input'])
                data[field]['key'][i] = 9 if i in (4,6) else 'other'
                self.assertEqual(predict(data,tick,exercise=True)['answers']['recipient'],['q0','q2'])
            for key, bad in [('units',True), ('units',2), ('at',tick), ('at',-1)]:
                data = deepcopy(row['input'])
                data[field][key] = bad
                self.assertEqual(predict(data,tick,exercise=True)['answers']['recipient'],['q0','q2'])
        for key,bad in [('product',[1]),('product',[False]),('cell','unknown')]:
            data = deepcopy(row['input'])
            data['reserve'][key] = bad
            self.assertEqual(predict(data,tick,exercise=True)['answers']['recipient'],['q0','q2'])

    def test_ambiguity_fails_closed(self):
        row = self.example[5,1]
        tick = row['result']['tick']
        for field in ('need','reserve'):
            data = deepcopy(row['input'])
            data[field] = None
            self.assertTrue(predict(data,tick,exercise=True)['query'])
            self.assertEqual(predict(data,tick,exercise=True)['answers']['select'],['q0','q5'])
        for i in (0,1):
            data = deepcopy(row['input'])
            rows = data['need']['rows']
            rows[0][i] = rows[1][i]
            self.assertEqual(predict(data,tick,exercise=True)['answers']['recipient'],['q0','q5'])

    def test_post_outcome_injection_and_expiry(self):
        row = self.example[3,1]
        data = row['input']
        for prefix, at in [(dict(data,final='q3'),row['result']['tick']),
                           (data,data['begin']+AGE),({},1)]:
            answer = predict(prefix,at,exercise=True)
            self.assertFalse(answer['query'])
            self.assertTrue(all(len(v)==6 for v in answer['answers'].values()))
