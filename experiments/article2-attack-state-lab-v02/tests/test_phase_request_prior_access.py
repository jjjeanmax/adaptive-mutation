import json
from pathlib import Path
import unittest

from phase_request_prior_access import ALL, COUNT, PriorAccess, witnessed, supported, condition

ROOT = Path(__file__).resolve().parents[3]/'analyses/article_chain_20261221'
OK = (1,1,COUNT+3)
OTHER = (1,1,3)
READ = (0,1,COUNT+2)


def model():
    def get(file):
        return json.loads((ROOT/file).read_bytes())
    return PriorAccess(get('model222.json'),get('model224.json'),
                       get('sealed224d.json')['allowed'],get('continuations231.json')['rows'])


class Evidence(unittest.TestCase):
    def test_latest_by_service(self):
        self.assertFalse(witnessed((OTHER,READ),1))
        self.assertTrue(witnessed((OTHER,OK,READ),1))
        for mark in (0,2):
            h = (OTHER,OK,(1,mark,COUNT+3),READ)
            self.assertFalse(witnessed(h,1))
            self.assertTrue(witnessed(h,None))
            self.assertTrue(witnessed(h+(OK,),1))
        self.assertFalse(witnessed(((0,1,3),),0))
        self.assertFalse(witnessed((OK,(1,1,0)),None))

    def test_quantifiers_across_states(self):
        p = [('a',0,(OK,)),('a',1,()),('b',1,(OK,))]
        self.assertEqual(supported(p,1),(False,True))
        self.assertEqual(supported([],1),(False,False))
        self.assertEqual(condition(63,8,p,1),(63,8,63,8,63,63))
        self.assertEqual(condition(63,8,p+[('c',1,())],1),(63,8,63,63,63,63))
        self.assertEqual(condition(63,8,p[-1:],1),(63,8,8,8,63,8))
        for phase in (16,32):
            self.assertEqual(condition(63,phase,p,1)[-1],ALL)
            self.assertEqual(condition(63,phase,p[-1:],0)[-1],phase)
        for mask in range(1,64):
            self.assertEqual(condition(mask,mask,p,1),(mask,)*6)
        for mask in (False,0,64,5,16):
            self.assertEqual(condition(9,mask,p,1),(ALL,)*6)

    def test_replies_never_repair_a_missing_status(self):
        x = model()
        x.begin(1,'POST',1,3)
        x.closed(None)
        x.returned(2,1,200)
        x.begin(3,'GET',1,2)
        self.assertEqual(supported(x.tracker.open[2],1),(False,False))
        self.assertEqual(x.begin(3,'GET',1,2),(ALL,ALL))
        self.assertEqual(x.begin(4,'GET',1,2),(ALL,ALL))

    def test_expiry_and_symmetry(self):
        for slot in (0,1):
            x = model()
            x.begin(1,'POST',1,3)
            x.closed(200)
            x.returned(2,slot,200)
            x.begin(3,'GET',1,2)
            self.assertEqual(supported(x.tracker.open[2],1),(False,True))
            x.closed(200)
            x.returned(4,slot,200)
            x.begin(250000004,'GET',1,2)
            self.assertEqual(supported(x.tracker.open[2],1),(False,False))
