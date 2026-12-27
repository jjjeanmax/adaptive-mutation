import json
from pathlib import Path
import unittest

from phase_request_pending_transfer import PendingTransfers, UNKNOWN


MODEL = json.loads((Path(__file__).resolve().parents[3]/
    'analyses/article_chain_20261221/model222.json').read_bytes())


class Fixed:
    def infer(self,*args):
        return 16,63


def feed(obj, at, verb, kind, lane, relay=False, status=200, start=None):
    value = obj.begin(at,at-1 if start is None else start,verb,1,kind)
    assert obj.close(status,relay)
    assert obj.returned(at+1,lane,200)
    return value


class PendingTests(unittest.TestCase):
    def test_return_must_be_observed(self):
        o = PendingTransfers(MODEL)
        o.begin(10,9,'POST',0,4)
        self.assertTrue(o.close(404,False))
        self.assertEqual(len(o.states),2)
        o.begin(12,11,'GET',0,2)
        self.assertTrue(o.close(200,False))
        self.assertEqual(len(o.states),2)
        self.assertTrue(o.returned(13,0,200))
        self.assertEqual(len(o.states),1)
        self.assertEqual(len(o.begin(14,12,'GET',0,2)),6)
        self.assertTrue(o.close(200,False))
        self.assertEqual(o.begin(15,14,'GET',0,2),UNKNOWN)
        self.assertEqual(o.reason,'overlap')

    def test_loss_does_not_restore_hidden_status(self):
        o = PendingTransfers(MODEL)
        o.begin(4,3,'POST',0,4)
        self.assertTrue(o.close(None,True))
        self.assertTrue(o.returned(7,1,200))
        line = next(iter(o.states))[1]
        self.assertEqual(line.prior,0)
        self.assertEqual(line.history[0][1],0)

    def test_conflict_and_capacity(self):
        o = PendingTransfers(MODEL)
        o.begin(10,9,'POST',0,4)
        self.assertTrue(o.close(200,True))
        self.assertFalse(o.returned(11,1,401))
        self.assertEqual(o.begin(12,11,'POST',0,4),UNKNOWN)
        self.assertEqual(o.reason,'conflict')
        o = PendingTransfers(MODEL,capacity=1)
        o.begin(10,9,'POST',0,4)
        self.assertFalse(o.close(200,True))
        self.assertEqual(o.reason,'capacity')
        self.assertEqual(o.begin(15,14,'GET',0,2),UNKNOWN)

    def test_partial_ownership(self):
        for relay,status,start,union in ((True,200,79,16),(True,200,50,49),
                                         (False,200,79,49),(True,None,79,49)):
            o = PendingTransfers(MODEL)
            o.model = Fixed()
            for t in (10,20,30,40):
                feed(o,t,'GET',2,0)
            feed(o,50,'POST',4,0,relay,status)
            result = o.begin(80,start,'POST',1,4)
            self.assertEqual(result[0],49)
            self.assertEqual(result[1],union)
            self.assertEqual(result[2],16 if status and start>50 else 49)
            self.assertEqual(len(o.pending[-1]),2)

    def test_bad_clock_input(self):
        for bad in ((2,3,'POST',0,4),(1,True,'GET',0,2),(1,0,'GET',0,-2)):
            o = PendingTransfers(MODEL)
            self.assertEqual(o.begin(*bad),UNKNOWN)
            self.assertEqual(o.reason,'order_or_input')
