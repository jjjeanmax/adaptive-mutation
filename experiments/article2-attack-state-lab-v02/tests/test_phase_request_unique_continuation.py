import json
from pathlib import Path
import unittest

from phase_request_competing_transfer import continuation
from phase_request_unique_continuation import (
    UniqueContinuation, challenge, unique, support, UNKNOWN,
)

MODEL = json.loads((Path(__file__).resolve().parents[3]/
    'analyses/article_chain_20261221/model222.json').read_bytes())
RULES = [([5],2,2,2,2),([4],2,16,16,16),([4,5],2,2,2,18)]


class TestUnique(unittest.TestCase):
    def test_owner_requires_agreement(self):
        self.assertEqual(unique([(1,-1),(1,None)]),1)
        self.assertEqual(unique([(None,1),(-1,1)]),2)
        for votes in ([],[(1,0)],[(1,1)],[(1,-1),(-1,1)],[(None,None)],[(0,-1)]):
            self.assertEqual(unique(votes),0)

    def test_history(self):
        table = continuation(RULES)
        self.assertEqual(support(table,(4,),4),1)
        self.assertEqual(support(table,(5,),4),-1)
        self.assertEqual(support(table,(4,5),4),0)
        self.assertEqual(support(table,(0,5),4),0)
        self.assertEqual(support(table,(),4),0)
        self.assertEqual(support(table,(4,),0),0)
        self.assertEqual(support(table,(3,4),4),0)

    def test_narrow_and_disagree(self):
        self.assertEqual(challenge(49,16),(16,16))
        self.assertEqual(challenge(1,16),(1,17))
        self.assertEqual(challenge(63,49),(63,63))
        self.assertEqual(challenge(5,16),(5,5))

    def test_two_free_confirmed_transfers_cannot_assign(self):
        class Fixed:
            def infer(self,*args):
                return 16,63
        obs = UniqueContinuation(MODEL,RULES)
        obs.model = Fixed()
        for lane in (0,1):
            t = lane*50+10
            for i in range(5):
                x = t+10*i
                obs.begin(x,x-1,'POST' if i==4 else 'GET',0,4 if i==4 else 2)
                self.assertTrue(obs.close(200,i==4))
                self.assertTrue(obs.returned(x+1,lane,200))
        row = obs.begin(160,159,'POST',0,4)
        self.assertEqual(row[:2],(49,49))
        self.assertFalse(obs.sole_transfer(160,159,'POST',0,4))
        self.assertEqual(row[-1],0)

    def test_flip_keeps_decision(self):
        def observe(flip):
            obs = UniqueContinuation(MODEL,RULES)
            for i,kind in enumerate((5,4)):
                t = 10*(i+1)
                obs.begin(t,t-1,'POST' if i else 'GET',1,kind)
                self.assertTrue(obs.close(200,bool(i)))
                self.assertTrue(obs.returned(t+1,i^flip,200))
            return obs.begin(30,29,'POST',1,4)
        direct,flipped = observe(0),observe(1)
        self.assertEqual(direct[:-1],flipped[:-1])
        self.assertEqual((direct[-1],flipped[-1]),(2,1))

    def test_invalid_is_unknown(self):
        obs = UniqueContinuation(MODEL,RULES)
        self.assertEqual(obs.begin(1,2,'POST',1,4),UNKNOWN)
        self.assertEqual(obs.estimate(3,2,'POST',1,4),63)
