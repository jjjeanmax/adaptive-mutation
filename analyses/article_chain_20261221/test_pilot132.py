"""Protocol tests with no model imports, archive records or controller effects."""
import unittest
from pilot132 import estimate, at_use


class Fake:
    def __init__(self):
        self.packets = []

    def update(self,p):
        self.packets.append(p)
        k = p['tick']
        return dict(request_ns=k*50000000,reason='immediate' if k%4==0 else 'between_requests',
                    possible=[int(p['task'][0]=='b')] if k%4==0 else list(range(6)))


class Pilot(unittest.TestCase):
    def setUp(self):
        self.m = Fake()
        self.block = dict(session='s'*12,until_ns=895000000,tasks=[
            dict(task=x*12,complete=True,events=[dict(occurred_ns=t,received_ns=t,bytes=70)
                                                for t in (199999999,200000000,849999999,850000000)])
            for x in 'ab'])

    def test_strict_cut_and_terminal(self):
        r = estimate(self.m,self.block)
        for group in (self.m.packets[:14],self.m.packets[14:]):
            self.assertEqual([len(x['events']) for x in group],[1,1]+[0]*11+[1])
            self.assertEqual([x['final'] for x in group],[False]*13+[True])
        self.assertEqual([t['label'] for t in r['tasks']],['quiet','active'])
        r['tasks'].reverse()
        self.assertEqual(at_use(self.block,r,154999999)['b'*12]['label'],'active')
        self.assertEqual(at_use(self.block,r,155000000)['b'*12]['reason'],'expired')
        self.assertIsNone(at_use(self.block,r,155000000)['b'*12]['label'])
        r['tasks'][0]['label']='quiet'
        with self.assertRaises(ValueError):
            at_use(self.block,r,1)

    def test_no_old_singleton(self):
        def new(packet):
            if packet['tick']==16:
                return dict(request_ns=800000000,possible=list(range(6)),reason='pending')
            if packet['tick']==17:
                return dict(request_ns=800000000,possible=list(range(6)),reason='uncertain')
            return Fake.update(self.m,packet)
        self.m.update = new
        self.block['tasks'][1]['complete'] = False
        r = estimate(self.m,self.block)
        self.assertEqual([i['label'] for i in r['tasks']],[None,None])
        self.assertEqual([i['reason'] for i in r['tasks']],['uncertain','missing_source'])
        self.assertEqual([x["tick"] for x in self.m.packets],list(range(4,16)))

    def test_bad_ids_and_times(self):
        r = estimate(self.m,self.block)
        r['tasks'][1]['task']='a'*12
        with self.assertRaises(ValueError):
            at_use(self.block,r,0)
        t = self.block['tasks'][1]
        for key,value in [('task','a'*12),('complete',1),('role','goal')]:
            with self.assertRaises(ValueError):
                estimate(self.m,dict(self.block,tasks=[self.block['tasks'][0],dict(t,**{key:value})]))
        for changes in [dict(received_ns=895000000),dict(bytes=True),dict(occurred_ns=860000000),dict(status=200)]:
            extra = dict(t,events=[dict(t['events'][-1],**changes)])
            with self.assertRaises(ValueError):
                estimate(self.m,dict(self.block,tasks=[self.block['tasks'][0],extra]))
