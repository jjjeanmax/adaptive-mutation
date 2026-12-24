from itertools import combinations_with_replacement
from unittest import TestCase
from limits103 import bound,coverage,MAX


class Threshold(TestCase):
    def test_exact(self):
        for spare in (0,1,2):
            for wrong in (0,1,2,3):
                for hits in combinations_with_replacement((0,2,5),3):
                    for errors in combinations_with_replacement((0,2,5),wrong):
                        if 16+spare+wrong>20:
                            continue
                        v = bound(20,16+spare,wrong,list(hits),list(errors))
                        for t in (0,1,2,3,5,6,MAX):
                            ok=16+spare-sum(p>=t for p in hits)>=16 and sum(p<t for p in errors)<=1
                            self.assertEqual(ok,v['lower']<=t<=v['upper'])

    def test_impossible(self):
        self.assertGreater(bound(218,174,11,[],[1])['lower'],MAX)
        self.assertLess(bound(218,178,11,[],[])['upper'],0)
        self.assertEqual(bound(218,178,13,[],[14976]*3)['upper'],14976)
        self.assertEqual(bound(503,411,12,[28368]*9,[])['lower'],28369)

    def test_pooled(self):
        ranges=[(0,0),(0,3),(2,MAX),(5,4),(MAX,MAX)]
        self.assertEqual(coverage(ranges),[[0,0,2],[1,1,1],[2,3,2],[4,MAX-1,1],[MAX,MAX,2]])

    def test_invalid(self):
        with self.assertRaises(ValueError):
            bound(0,0,0,[],[])
        with self.assertRaises(ValueError):
            bound(100,80,5,[],[-1])
