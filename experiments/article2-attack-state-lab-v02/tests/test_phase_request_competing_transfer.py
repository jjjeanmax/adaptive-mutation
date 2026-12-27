from pathlib import Path
import json
import unittest

from phase_request_competing_transfer import (CompetingTransfer, absent, continuation,
                                               UNKNOWN, GAP)
from phase_request_pending_transfer import PendingTransfers, SCALE

MODEL = json.loads((Path(__file__).resolve().parents[3]/
    'analyses/article_chain_20261221/model222.json').read_bytes())
RULES = [([5],2,2,2,18),([4,5],2,2,18,18)]


class Fake:
    def infer(self,hist,method,service,kind):
        return (16 if hist and hist[-1][2]%7==4 else 1),63


def prepared(rows=RULES,peer=True):
    o = CompetingTransfer(MODEL,rows)
    o.model = Fake()
    o.weight = lambda x,y: 2*SCALE
    for at,kind,line in [(i,2,0) for i in [10,20,30,40]]+[(50,4,0),(60,4,1),(70,5,1)]:
        o.begin(at,at-1,'POST' if kind==4 else 'GET',1,kind)
        assert o.close(200,kind==4)
        if at<70 or peer:
            assert o.returned(at+1,line,200)
    return o


class CompetitionTests(unittest.TestCase):
    def test_one_missing_operation(self):
        o = prepared()
        self.assertEqual(o.begin(90,89,'POST',1,4),(49,16,49,16,16,49,49))
        self.assertEqual(len(o.pending[3]),2)
        self.assertTrue(o.close(200,False))
        self.assertTrue(o.returned(99,1,200))
        self.assertEqual(len(o.states),1)
        self.assertEqual(next(iter(o.states))[1].stamp,90)

    def test_keep_unknown_and_observed_competition(self):
        for rows in [[],[([5],1,2,2,2)],[([5],2,18,18,18)]]:
            self.assertEqual(prepared(rows).begin(90,89,'POST',1,4),
                             (49,16,49,49,49,49,49))
        self.assertEqual(prepared([]).estimate(90,89,'POST',1,4),49)

    def test_prerequisites(self):
        self.assertEqual(prepared(peer=False).begin(90,89,'POST',1,4),(49,16,16,16,16,16,16))
        self.assertEqual(prepared().begin(90,50,'POST',1,4),(49,)*7)
        o = prepared()
        self.assertEqual(o.begin(1,2,'POST',1,4),UNKNOWN)
        self.assertEqual(o.estimate(90,89,'POST',1,4),63)

    def test_missing_and_unseen_tail(self):
        table = continuation(RULES)
        self.assertEqual(absent(table,((1,1,7),(0,1,12)),4),(True,False,False,False))
        self.assertEqual(absent(table,((1,1,12),),0),(False,)*4)
        self.assertEqual(absent(table,(),4),(False,)*4)
        self.assertEqual(prepared().begin(90+GAP,89+GAP,'POST',1,4),(1,)*7)

    def test_bad_rules(self):
        for rows in [RULES*2,[([0],1,2,2,2)],[([1],2,2,4,6)],[([2],2,2,2,1)]]:
            with self.assertRaises(ValueError):
                continuation(rows)

    def test_old_output_projection(self):
        o = CompetingTransfer(MODEL,RULES)
        p = PendingTransfers(MODEL)
        for i,k in enumerate([1,4,4,0,3,5,1,6]):
            args = (10*i+1,10*i,'POST',1,k)
            row = o.begin(*args)
            self.assertEqual(row[0],p.begin(*args)[3])
            for t in (p,o):
                self.assertTrue(t.close(200,False))
                self.assertTrue(t.returned(10*i+2,i%2,200))
            self.assertEqual(o.states,p.states)
