from copy import deepcopy
from hashlib import sha256
import random
import unittest

import score120 as s
import verify120 as v
from live120 import Combined
from test_renewal119 import IDS


class TestIndependent(unittest.TestCase):
    def test_winner_limits(self):
        for proposal in range(7):
            self.assertEqual(v.alternative('checked',proposal,True,(0,1,False)),proposal)
            self.assertEqual(v.alternative('cadence',proposal,False,(0,1,True)),proposal)
            self.assertEqual(v.alternative('hold',proposal,True,(0,1,True)),proposal)
        self.assertEqual(v.alternative('cadence',0,True,(1,1,True)),6)
        self.assertEqual(v.alternative('pause',0,True,(1,1,True)),0)
        self.assertEqual(v.alternative('unchecked',3,True,(0,1,False)),0)

    def test_reconstruct_packet(self):
        record=dict(clients=[dict(actor=k,time_s=x,status=200)
                     for k in ('x','y') for x in (.1,.15,.25,.49,23.91,23.95,24)])
        frames,counts=v.channel(record['clients'],random.Random(1))
        self.assertEqual(frames,list(v.m.channels(record,random.Random(1))))
        self.assertGreater(counts['disabled'],0)
        self.assertEqual((counts['regular'],counts['slow'],counts['zero']),(10,8,12))

    def test_proof(self):
        r=dict(clients=[dict(actor=k,time_s=x,status=200) for k,x in
                        [('a',.03),('a',.13),('a',.23),('a',.33),('z',.35)]])
        frames,_=v.channel(r['clients'],random.Random(40))
        tag=v.cues(frames,'regular',True)
        self.assertEqual(tag[7],(False,True,True))
        self.assertEqual(tag[5],(True,False,True))
        self.assertEqual(tag[9],(False,False,True))

    def test_zero_onset_strict(self):
        ref=([0,202000000,250000000],[2,3,0])
        times=[(i+4)*s.risk.STEP+1000 for i in range(477)]
        rows=[((i+4)*s.risk.STEP,t,None,0,0 if i==0 else 6) for i,t in enumerate(times)]
        self.assertEqual(s.flags(ref,rows,times),{0})
        rows[0]=(200000000,times[1],None,1,0)
        self.assertEqual(s.flags(ref,rows,times),set())

    def test_switch_counts(self):
        self.assertEqual(s.paired({1,3},{1,2}),dict(n=2,shared=1,added=1,lost=1))

    def test_gate_requires_both_metrics(self):
        row=dict(grid=dict(total=dict(correct=81,wrong=5),passed=18),
                 from_three=[dict(hit=81)],passed=[3]*6,exposure_change=dict(interval_added=0))
        data={'renew':row,'cadence':deepcopy(row)}
        exposure={k:{'all':{'q0_ns':'100'}} for k in data}
        data['cadence']['grid']['total']['correct']=82
        self.assertFalse(s.gate(data,exposure)['passed'])
        data['cadence']['from_three'][0]['hit']=82
        self.assertTrue(s.gate(data,exposure)['passed'])
        data['cadence']['exposure_change']['interval_added']=1
        self.assertFalse(s.gate(data,exposure)['passed'])

    def test_shared_response_digests(self):
        engine=Combined()
        calls={k:[None]*477 for k in v.m.RULES}
        feeds=list(v.m.channels(dict(clients=[]),random.Random(0)))
        rows=[]
        for i,channel in enumerate(feeds):
            h=dict(session=IDS[0],task=IDS[1],sources=v.m.SOURCES,events=[],
                   tick=i+4,returns=channel,final=i==476)
            msg=engine.update(h)
            for name,answers in msg['responses'].items():
                for j,q,_ in answers:
                    calls[name][j-4]=[i,q]
            rows.append([2,10,*msg['scores'],0,msg['top'],msg['prob']])
        pins={k:sha256(v.s.pack(values)).hexdigest() for k,values in calls.items()}
        actual=v.verify_calls(rows,pins,feeds)
        self.assertEqual(len(actual),12)
        with self.assertRaises(ValueError):
            v.verify_calls(rows,dict(pins,hold='0'*64),feeds)


if __name__=='__main__':
    unittest.main()
