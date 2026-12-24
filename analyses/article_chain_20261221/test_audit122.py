"""Synthetic, independent prefix tests for the five responses in PLAN122."""
from hashlib import sha256
from math import nextafter
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit122 as a

EMPTY=(6,6,True)
LOST=(6,6,False)
ONE=(1,1,True)


def msg(tick,renew=6,ten=6):
    stop=tick*a.STEP-a.LAG
    packet=dict(until=stop,parts=[dict(tail=[],count=0),
                                  dict(tail=[[stop-a.STEP,200]],count=1)])
    event=dict(occurred_s=(tick-1)/20,received_s=(tick-1)/20)
    return tick,[event],packet,renew,ten,True


def decide(prior,mix=1):
    return a.classify(prior,msg(4+len(prior)),mix,500001,mix,6)


def sample():
    replies={'mix':[],'veto':[]}
    updated=[]
    messages=[]
    codes=[]
    pin=sha256()
    for t in a.TICKS:
        message=msg(t)
        messages.append(message)
        updated.append([1,1,6,6,0,0,1,1,600000])
        replies['mix'].append((t*a.STEP,0,6,0,1))
        replies['veto'].append((t*a.STEP,0,6,0,6))
        codes.append([1,1,6,6,6])
        pin.update(a.s.m.pack([*message,1,600000,1,6,t==480]))
        pin.update(a.s.m.pack(codes[-1]))
    return replies,updated,messages,[pin.hexdigest(),a.s.m.encode(codes),a.s.m.encode([1]*477)]


class Audit(unittest.TestCase):
    def test_only_unknown_and_strictly_over_half(self):
        x=msg(4)
        for top,p in ((1,500000),(2,999999)):
            self.assertEqual(a.classify([],x,top,p,1,6),[6]*5)
        self.assertEqual(a.classify([],msg(4,2,2),1,900000,1,2),[2]*5)
        self.assertEqual(a.classify([],msg(4,2,2),1,900000,1,6),[6]*5)
        self.assertEqual(a.classify([],x,1,500001,1,6),[1,1,6,6,6])
        x[2]['parts'][0]=None
        self.assertEqual(a.classify([],x,1,500001,1,6),[6]*5)

    def test_occurrence_not_arrival_and_strict_clock(self):
        x=msg(5)
        self.assertEqual(a.classify([ONE],x,1,500001,1,6),[1]*5)
        x[1][0]['occurred_s']=nextafter(.2,0.)
        self.assertEqual(a.classify([ONE],x,1,500001,1,6),[1,6,6,6,6])
        x[1][0]['received_s']=.25
        with self.assertRaises(ValueError):
            a.classify([ONE],x,1,500001,1,6)

    def test_either_tail_boundary_and_future_mark(self):
        x=msg(5)
        packet=x[2]
        packet['parts'].reverse()
        self.assertEqual(a.classify([ONE],x,1,500001,1,6),[1]*5)
        tail=packet['parts'][0]['tail']
        tail[0][0]-=1
        self.assertEqual(a.classify([ONE],x,1,500001,1,6),[1,6,6,6,6])
        tail[0][0]=packet['until']
        with self.assertRaises(ValueError):
            a.classify([ONE],x,1,500001,1,6)

    def test_last_known_only_and_five_previous(self):
        self.assertEqual(decide([ONE]+[EMPTY]*4),[1]*5)
        self.assertEqual(decide([ONE]+[EMPTY]*5),[1,1,6,6,6])
        self.assertEqual(decide([ONE,(2,6,True),EMPTY]),[1,1,6,6,6])
        self.assertEqual(decide([ONE]*30+[(2,6,True),ONE]),[1]*5)

    def test_age_is_not_reset_by_abstentions_or_reconfirmation(self):
        for n in (5,6,24,25):
            past=[ONE]+[EMPTY]*(n-2)+[ONE]
            self.assertEqual(decide(past),[1,1,1,1 if n<=24 else 6,1 if n<=5 else 6])
        self.assertEqual(decide([ONE,LOST]),[1,1,6,6,6])
        self.assertEqual(decide([ONE]*24+[LOST,ONE]),[1,1,1,6,6])

    def test_zero_guard_survives_loss_and_expires(self):
        zero=(0,6,True)
        for signal in ((3,6,True),(6,3,True)):
            past=[signal,LOST,zero,EMPTY,EMPTY]
            self.assertEqual(decide(past,0),[0,0,0,6,6])
            self.assertEqual(decide(past+[EMPTY],0),[0]*5)
        self.assertEqual(a.classify([zero],msg(5,3),0,900000,0,6),[0]*5)

    def test_full_stream_cannot_repeat_own_output_or_cross_streams(self):
        record=sample()
        for _ in range(2):
            self.assertEqual(a.check_stream(*record),dict(same=477,fresh=477))
        saved=record[-1]
        rows=a.s.m.decode(saved[1])
        rows[-1][-1]=1
        saved[1]=a.s.m.encode(rows)
        with self.assertRaisesRegex(ValueError,'tick 480'):
            a.check_stream(*record)

    def test_digest_clock_and_types(self):
        record=sample()
        stamp,codes,cost=record[-1]
        altered=a.s.m.decode(codes)
        altered[0][0]=True
        for k,bad in enumerate(('f'*64,a.s.m.encode(altered),a.s.m.encode([1]*476+[0]))):
            fields=[stamp,codes,cost]
            fields[k]=bad
            with self.assertRaises(ValueError):
                a.check_stream(*record[:-1],fields)


if __name__=='__main__':
    unittest.main()
