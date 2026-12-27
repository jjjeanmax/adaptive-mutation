import json
from pathlib import Path
import unittest

from phase_request_supported_continuation import SupportedContinuation, fuse, UNKNOWN

ROOT = Path(__file__).resolve().parents[3]/'analyses/article_chain_20261221'


def estimator():
    def data(name):
        return json.loads((ROOT/name).read_bytes())
    return SupportedContinuation(data('model222.json'),data('model224.json'),
                                 data('sealed224d.json')['allowed'],data('continuations231.json')['rows'])


class Fusion(unittest.TestCase):
    def test_conflicts_and_singletons(self):
        for x,y,pair in [(4,4,(4,4)),(1,63,(1,63)),(63,1,(1,63)),
                         (1,4,(63,63)),(63,63,(63,63))]:
            self.assertEqual(fuse(63,x,y),pair)
        self.assertEqual(fuse(1,4,4),(1,1))
        self.assertEqual(fuse(5,16,16),(5,5))
        self.assertEqual(fuse(5,True,1),(63,63))

    def test_all_legal_proposals(self):
        for base in range(1,64):
            options = [base]+[1<<q for q in range(6) if base&(1<<q)]
            for a in options:
                for b in options:
                    value,agreement = fuse(base,a,b)
                    self.assertEqual(fuse(base,b,a),(value,agreement))
                    self.assertEqual(agreement,a if a==b else base)
                    self.assertEqual(value&base,value)
                    if base!=value:
                        self.assertEqual(value.bit_count(),1)
                        self.assertIn(value,(a,b))

    def test_stream_and_renaming(self):
        one,two = estimator(),estimator()
        for i,k in enumerate([3,5,4,4,4,5,1,2,6,0,3,4,4,0,0,0,1]):
            t = i*10+1
            args = t, ('GET' if k not in (3,4) else 'POST'), i%3, k
            out = one.compare_at(*args)
            self.assertEqual(two.begin(*args),(out[3],out[0]))
            for model,slot in ((one,i%2),(two,1-i%2)):
                model.closed(200 if k else None)
                self.assertTrue(model.returned(t+1,slot,200))

    def test_invalid_falls_back(self):
        q = estimator()
        self.assertEqual(q.compare_at(1,'GET',0,0),UNKNOWN)
        q.closed(200)
        self.assertFalse(q.returned(2,0,404))
        self.assertEqual(q.begin(3,'GET',0,1),(63,63))
