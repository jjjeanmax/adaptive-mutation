from itertools import product
import unittest

from phase_request_prefix_need import (Scope, Order, Request, Prefix, evaluate,
                                       LIMIT, UNKNOWN, NEEDED, SATISFIED)

S = Scope('s','t','cycle','book','edition','worker')
O = Order(S,10,(0,0,1),2,3*LIMIT)
R = Request(S,2,'a','b',0,12)
P = Prefix(S,1,'a',9,9,5,7)


class TestNeed(unittest.TestCase):
    def test_exact_bounds(self):
        for a,b,c,d in product(range(7,13), repeat=4):
            if a>b or c>d:
                continue
            possible=set(range(a,b+1)).intersection(range(c,d+1))
            checks={v<10 for v in possible}
            verdict=NEEDED if checks=={True} else SATISFIED if checks=={False} else UNKNOWN
            x,y=P._replace(lower=a,upper=b),P._replace(lower=c,upper=d)
            self.assertEqual(evaluate(8,R,O,x,y), (verdict,9 if verdict==NEEDED else 8))
            self.assertEqual(evaluate(8,R,O,y,x), evaluate(8,R,O,x,y))

    def test_first(self):
        p=P._replace(count=0,last='',lower=0,upper=0)
        q=R._replace(previous='',position=1)
        self.assertEqual(evaluate(2,q,O,p,p),(NEEDED,3))
        self.assertEqual(evaluate(2,q,O,p._replace(upper=1),p),(UNKNOWN,2))

    def test_expiry(self):
        self.assertEqual(evaluate(8,R._replace(at=5+LIMIT),O,P,P),(NEEDED,9))
        for at in (7,5+LIMIT+1,3*LIMIT,True,-1):
            self.assertEqual(evaluate(8,R._replace(at=at),O,P,P),(UNKNOWN,8))
        self.assertEqual(evaluate(8,R,O._replace(expires=12),P,P),(UNKNOWN,8))

    def test_scope_and_order(self):
        for key in S._fields:
            other=S._replace(**{key:'other'})
            self.assertEqual(evaluate(8,R,O._replace(scope=other),P,P),(UNKNOWN,8))
            self.assertEqual(evaluate(8,R,O,P._replace(scope=other),P),(UNKNOWN,8))
        for d in (dict(position=True),dict(position=0),dict(position=3),dict(part=True),
                  dict(part=1),dict(token='a'),dict(previous=''),dict(scope=None)):
            self.assertEqual(evaluate(8,R._replace(**d),O,P,P),(UNKNOWN,8))

    def test_malformed_records(self):
        for d in (dict(last='b'),dict(through=8),dict(through=1),dict(received=12),
                  dict(count=True),dict(count=2),dict(lower=0),dict(lower=True),
                  dict(lower=10),dict(upper=float('inf'))):
            self.assertEqual(evaluate(8,R,O,P,P._replace(**d)),(UNKNOWN,8))
        for i in range(4):
            args=[R,O,P,P]
            args[i]=None
            self.assertEqual(evaluate(8,*args),(UNKNOWN,8))

    def test_monotone(self):
        for mask in range(1,64):
            self.assertEqual(evaluate(mask,R,O,P,P),(NEEDED,mask|1))
            self.assertEqual(evaluate(mask,R,O._replace(target=9),P,P),(SATISFIED,mask))
            self.assertEqual(evaluate(mask,R,O,P,None),(UNKNOWN,mask))
        for mask in (False,True,None,-1,0,64):
            self.assertEqual(evaluate(mask,R,O,P,P),(UNKNOWN,63))
