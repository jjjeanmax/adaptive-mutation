import unittest
from decimal import Decimal
import lanes122 as l


def client(*pairs):
    return l.index(dict(clients=[dict(actor=a,time_s=t,status=200) for a,t in pairs]))


def packet(data,missing=()):
    return dict(until=190_000_000,parts=[None if i in missing else l.z.source(seq,190_000_000)
                                         for i,seq in enumerate(data[0])])


class ClientExposure(unittest.TestCase):
    def check(self,data,expected,missing=()):
        self.assertEqual(l.exposure(data,packet(data,missing),150_000_000,200_000_000),expected)

    def test_equal_arrivals(self):
        for a,b in [('legit','agent'),('agent','legit')]:
            self.check(client((a,.15),(b,.15)),('both','in_snapshot'))

    def test_after_snapshot(self):
        for t in (.19,.199):
            self.check(client(('agent',t),('legit',.17)),('legit_only','late_window'))

    def test_no_reply_at_cut(self):
        self.check(client(('agent',.149),('agent',.20)),('neither','no_reply'))

    def test_missing_is_not_empty(self):
        self.check(client(('legit',.16),('agent',.17)),('incomplete','masked'),(1,))
        self.check(client(('legit',.16),('agent',.17)),('incomplete','in_snapshot'),(0,))

    def test_incomplete_tail_rejected(self):
        data=client(('agent',.16))
        snap=packet(data)
        snap['parts'][0]['tail']=[]
        with self.assertRaises(ValueError):
            l.exposure(data,snap,150_000_000,200_000_000)

    def test_delivery_at_cut_rejected(self):
        with self.assertRaises(ValueError):
            list(l.delivered([([dict(occurred_s=.18,received_s=.2)],{})],[(200_000_000,0,0)]))

    def test_service_prefix(self):
        messages=[([dict(occurred_s=.16,received_s=.18)],{}),
                  ([dict(occurred_s=.09,received_s=.22)],{}),([],{}),
                  ([dict(occurred_s=.30,received_s=.31)],{})]
        out=list(l.delivered(messages,[(i*50_000_000,0,0) for i in range(4,8)]))
        self.assertEqual([x for x,_ in out],[Decimal(160_000_000)]*3+[Decimal(300_000_000)])

    def test_boundary_and_older_view(self):
        from collections import Counter
        data=client(('legit',.16),('agent',.17))
        calls=[(200_000_000,210_000_000,1)]
        messages=[([],packet(data))]
        record={'clients':[dict(actor='legit',time_s=.16,status=200),
                           dict(actor='agent',time_s=.17,status=200)]}
        for boundary,expected in [(.15,1),(.2,0),(.21,0)]:
            record['truth']=[dict(time_s=.01,state=1),dict(time_s=boundary,state=2)]
            cells={'2':{'all':Counter(),'previous':Counter()}}
            l.trace(record,calls,messages,[225_000_000],cells)
            self.assertEqual(cells['2']['all']['wrong'],1)
            self.assertEqual(cells['2']['previous']['n'],expected)
            self.assertEqual(cells['2']['previous']['both'],expected)
