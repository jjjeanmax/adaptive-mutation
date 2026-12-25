"""Loss before numbering, a second observer and conservative application."""
from collections import Counter
import unittest

import balance136c as a
from balance136c import b, Balance, Count, MS, UNIT, read, HERE, LAB, digest


def pair(t,n=1):
    return b.Prefix(t,n,t-1,False),b.Prefix(t,0,-1,False)


class PrefixBalance(unittest.TestCase):
    def test_strict_cut_and_parallel_delivery(self):
        t=25*MS
        stamps=[t*UNIT-1,t*UNIT,t*UNIT+1]
        self.assertEqual(a.witness(stamps,t,10),Count(t,1,35*MS))
        self.assertEqual(a.witness(stamps[:1],t,10),a.witness(stamps,t,10))

    def test_expiry_and_missing(self):
        g=Balance()
        self.assertEqual(g.filter(3,6,0),6)
        g.publish(30,pair(25),Count(25,1,30))
        self.assertEqual(g.filter(30,6,0),0)
        self.assertEqual(g.filter(25+50*MS,6,0),6)
        g.publish(55*MS,pair(54*MS),Count(54*MS,1,55*MS))
        g.publish(56*MS,pair(55*MS),None)
        self.assertEqual(g.filter(56*MS,0,1),6)

    def test_pending_response_can_close(self):
        g=Balance()
        g.publish(30,pair(25),Count(25,2,30))
        self.assertEqual(g.filter(30,0,1),6)
        self.assertEqual(g.filter(30,4,4),4)
        g.publish(60,pair(50,2),Count(50,2,60))
        self.assertEqual(g.filter(60,0,1),1)
        self.assertEqual(g.filter(60,0,6),6)

    def test_refuse_future_or_mismatched_cuts(self):
        for s in (Count(25,1,31),Count(24,1,29),Count(25,True,28),Count(25,1,24)):
            g=Balance()
            g.publish(30,pair(25),s)
            self.assertFalse(g.valid)
            self.assertEqual(g.filter(30,0,1),6)

    def test_repeated_cut_and_counter_reversal(self):
        for t,n in ((25,2),(24,2),(40,1)):
            g=Balance()
            g.publish(30,pair(25,2),Count(25,2,30))
            g.publish(50,pair(t,n),Count(t,n,50))
            self.assertFalse(g.valid)
            self.assertEqual(g.filter(50,6,0),6)

    def test_shared_missing_response(self):
        lanes=[[(i*MS,200) for i in [3,9,15]],[(i*MS,200) for i in [60,65]]]
        events,_=b.records(lanes,[],'single',('clear',1),0,[1]*959)
        _,costs,_=b.replay(events)
        _,_,out=b.replay(events,[1]*len(costs))
        stamps=[i*MS*UNIT for i in [2,8,14,59,64,69]]
        for server,exp in ((stamps,6),(stamps[:-1],1)):
            rows,_=a.masked(events,out,server,1)
            self.assertEqual(a.w.View(rows).at(105*MS*UNIT)[-1],exp)

    def test_frozen_records(self):
        for mode in ('single','bursts'):
            doc=read('balance136c_'+mode)
            self.assertEqual(doc['method'],digest(LAB/'phase_request_balance.py'))
            self.assertEqual(doc['scorer'],digest(HERE/'balance136c.py'))
            if mode=='single':
                self.assertEqual([doc['controls'][f]['filtered'] for f in ('clean','client','both')],[0,0,18])
            for part in ('test','r06'):
                old=read(b.name(part,mode)+'_result')
                self.assertEqual(doc[part]['tape'],old['tape'])
                for case,r in doc[part]['cases'].items():
                    if case=='clear1' and part=='r06':
                        self.assertEqual(r['delivered'],{'0':204426,'1':2695,'2':23})
                    for axis,s in r['clock'].items():
                        self.assertEqual(s['before'],old['cases'][case]['totals'][axis+'/joint'])
                        self.assertEqual(sum(map(Counter,s['groups'].values()),Counter()),Counter(s['after']))
                        self.assertEqual(s['passed'],sum(a.w.enough(Counter(v)) for v in s['groups'].values()))
                        self.assertEqual(sum(s['removed'].values()),s['after']['unknown']-s['before']['unknown'])
                        for k in ('ok','wrong'):
                            self.assertEqual(s['removed'][k],s['before'][k]-s['after'][k])
                            self.assertGreaterEqual(s['removed'][k],0)


if __name__=='__main__':
    unittest.main()
