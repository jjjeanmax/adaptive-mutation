"""Fictional examples only. No acquisition and no archived outcomes."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import matched119 as x

CUT=200_000_000
U=x.SCALE
READ=x.ref.Read('stream',0,'agent',3,CUT,False,('a','p','GET',200,9),False)


def inspect(q=3,lag=100,offset=0,j=0,limit=900_000_000,reply=300_000_000):
    calls=[(CUT,CUT+lag,None,offset,q),None,None]
    return x.inspect(READ,100_000_000*U,limit*U,reply*U,j,calls)


class Matched(unittest.TestCase):
    def test_deadline_and_equal_return(self):
        self.assertEqual(inspect(lag=x.DUE)['timely'],1)
        self.assertEqual(inspect(lag=x.DUE+1)['timely'],0)
        self.assertEqual(inspect(reply=CUT+100)['timely_before_return'],0)
        self.assertEqual(inspect(reply=CUT+101)['timely_before_return'],1)
        self.assertEqual(inspect(limit=CUT+100)['timely'],0)
        self.assertEqual(inspect(limit=CUT+101)['timely'],1)

    def test_same_code_after_reentry_rejected(self):
        r=dict(events=[dict(received_s=.1)],truth=[dict(time_s=t,state=q) for t,q in
              ((0.,3),(.11,4),(.18,3))])
        at,end=x.reference(r,READ,[x.clock(y['time_s']) for y in r['truth']])
        counts=x.inspect(READ,at,end,300_000_000*U,0,[(CUT,CUT+1,None,0,3)])
        self.assertEqual((counts['correct'],counts['timely'],counts['same_at_cut']),(1,0,0))

    def test_deferred_sees_delayed_event_without_changing_request(self):
        counts=inspect(j=1,lag=51_000_000,offset=1)
        self.assertEqual((counts['timely'],counts['seen_at_request'],counts['seen_by_issue']),
                         (1,0,1))
        self.assertEqual(inspect(j=1)['seen_by_issue'],0)
        with self.assertRaises(ValueError):
            inspect(offset=1,lag=49_000_000)

    def test_lost_and_unknown_remain_in_denominator(self):
        hit=inspect(j=None)
        miss=inspect(q=6)
        pair=x.describe({('x',7,8):(hit,miss),('x',9,10):(hit,hit)})
        self.assertEqual((pair['pairs'],pair['streams'],pair['either_unknown']),(2,1,1))
        self.assertEqual((pair['both']['timely'],pair['both']['timely_seen_by_issue']),(1,0))
        self.assertEqual(pair['legit']['missing_or_outside'],2)
        self.assertEqual(pair['either_wrong'],0)

    def test_pairs_by_identity_not_totals(self):
        hit,miss=inspect(),inspect(q=0)
        a,b,c=('r',1,5),('r',3,6),('s',1,5)
        first={a:(hit,hit),b:(hit,hit),c:(miss,hit)}
        second={a:(hit,hit),b:(miss,hit),c:(hit,hit)}
        out=x.overlap(first,second)
        self.assertEqual((out['both'],out['either'],out['only_first'],out['only_second']),
                         (1,3,1,1))
        with self.assertRaises(ValueError):
            x.overlap(first,{a:(hit,hit)})

    def test_shift_at_exact_cut_and_ambiguous_key(self):
        raw=dict(source='http',occurred_s=.1,received_s=.15,status=200,method='GET',bytes=9)
        later=dict(raw,received_s=.2)
        self.assertEqual(x.projected(dict(events=[raw]),[[],[later]]),{0:1})
        with self.assertRaises(ValueError):
            x.projected(dict(events=[raw]),[[later]])
        with self.assertRaises(ValueError):
            x.projected(dict(events=[raw,raw]),[[],[later]])


if __name__=='__main__':
    unittest.main()
