"""Synthetic joins, overlap between pending queries and delivery gaps."""
from copy import deepcopy
import unittest
from live115 import Combined, MODES, RULES, receiver, parse, pack, EXTRA
from phase_linked_return import signal, Linked, LinkedMonitor, STEP
from phase_monitor import ALL
from test_corroboration106 import convert, stream_row, TICKS

MS = 1_000_000
KEY = ('s','t')
AT = 4*STEP


def records(method='GET',offset=1):
    success = method=='GET'
    status = 200 if success else 401
    times = (10,70,130) if success else (70,130)
    h = [((t-offset)*MS,method,status,(8,i if success else 22)) for i,t in enumerate(times)]
    c = [(t*MS,10,status) for t in times]
    return h,c


def step(obj,key,tick,*,base=(),up=True,available=True,last=False,q=3):
    h,c=records('GET' if q==3 else 'POST') if tick==4 else ([],[])
    events = [dict(occurred_ns=t,source='http',method=m,status=z,local_ref=list(ref))
              for t,m,z,ref in h]
    return obj.apply(key,tick,q,6,base,events,[[t,t,lane,z] for t,lane,z in c] if up else [],
                     observed=available,available=available,up=up,final=last)


class Link(unittest.TestCase):
    def test_exact_time_and_age(self):
        for d in (0,10):
            h,c=records(offset=d)
            self.assertEqual(signal(h,c,230*MS),3)
            self.assertIsNone(signal(h,c,230*MS+1))
        for d in (-1,11):
            self.assertIsNone(signal(*records(offset=d),AT))

    def test_aliases_and_order(self):
        h,c=records()
        self.assertEqual(signal([(t,m,z,(81,30-ref[1])) for t,m,z,ref in h[::-1]],
                                [(t,50,z) for t,_,z in c[::-1]],AT),3)
        self.assertIsNone(signal(h,[c[0],(70*MS,6,200),c[2]],AT))

    def test_ambiguity_on_either_side(self):
        h,c=records()
        for x,y in ((h+h[:1],c),(h,c+[(10*MS,111,200)]),(h+[(0,'POST',200,None)],c)):
            self.assertIsNone(signal(x,y,AT))
        self.assertEqual(signal([],c,AT,linked=False),3)

    def test_must_distinguish_objects(self):
        h,c=records()
        for ref in (None,(8,0),(11,4)):
            self.assertIsNone(signal(h[:2]+[(*h[2][:3],ref)],c,AT))
        h,c=records('POST')
        self.assertEqual(signal(h,c,AT),2)
        self.assertIsNone(signal(h[:1]+[(*h[1][:3],(8,1))],c,AT))

    def test_conflicting_support(self):
        h,c=records()
        a,b=records('POST')
        self.assertIsNone(signal(h+a,c+[(t,11,z) for t,_,z in b],AT))

    def test_earlier_reply_once_only(self):
        for phase in (2,3):
            obj=Linked()
            self.assertEqual(step(obj,KEY,4,q=phase),[(4,phase,'observed')])
            self.assertEqual(step(obj,KEY,5,base=[(5,1,'observed')]),[(5,1,'observed')])
            self.assertEqual(step(obj,KEY,6,base=[(4,6,'uncertain')],last=True),[])
            self.assertFalse(obj.entries)

    def test_no_replacement_or_promotion_on_close(self):
        self.assertFalse(step(Linked(),KEY,4,last=True))
        self.assertEqual(step(Linked(),KEY,4,base=[(4,1,'observed')]),[(4,1,'observed')])
        self.assertFalse(step(Linked('link2'),KEY,4,q=3))
        self.assertFalse(step(Linked('link3'),KEY,4,q=2))

    def test_gap_cannot_reissue_earlier_reply(self):
        for up in (False,True):
            obj=Linked()
            step(obj,KEY,4)
            self.assertEqual(step(obj,KEY,5,base=[(4,6,'missing_source'),(5,6,'missing_source')],
                                  available=False,up=up),[(5,6,'missing_source')])
            self.assertFalse(obj.entries)

    def test_explicit_auxiliary_gap_and_interleaving(self):
        obj=Linked()
        other=('s','x')
        step(obj,KEY,4)
        self.assertFalse(step(obj,other,4,up=False))
        self.assertEqual(step(obj,other,5,base=[(4,3,'observed')]),[(4,3,'observed')])
        self.assertFalse(step(obj,KEY,5,up=False))
        self.assertFalse(obj.entries[KEY][1])
        self.assertFalse(step(obj,KEY,6,base=[(4,6,'uncertain')]))

    def test_missing_scheduled_response_detected(self):
        obj=Linked()
        step(obj,KEY,4)
        step(obj,KEY,5)
        with self.assertRaises(ValueError):
            step(obj,KEY,6)

    def test_malformed_auxiliary_never_commits(self):
        m=LinkedMonitor()
        row=dict(convert(stream_row(4,'a')),returns=[[0,0,1,200]],returns_available=False)
        with self.assertRaises(ValueError):
            m.update(deepcopy(row))
        self.assertEqual(m.update(dict(row,returns=[]))['tick'],4)

    def test_combined_matches_monitors(self):
        combined=Combined()
        individual={m:LinkedMonitor(m) for m in MODES}
        targets={m:receiver(m) for m in RULES}
        for tick in TICKS:
            for job in 'ab':
                row=stream_row(tick,job,blind=job=='b' and tick==9)
                batch=[[tick*STEP-1,tick*STEP-1,0,200]] if job=='a' else []
                extra={k:batch for k in ('regular',*EXTRA)}
                msg=parse(pack(combined.update(dict(row,returns=extra))))
                packet=dict(convert(row),returns=batch,returns_available=True)
                for m,engine in individual.items():
                    expected=engine.update(packet)
                    self.assertEqual(expected['responses'],msg['responses'][m])
                for m in EXTRA:
                    self.assertEqual(msg['responses'][m],msg['responses']['linked'])
                for m,target in targets.items():
                    view=target.receive(dict(expected,mode=m,responses=msg['responses'][m]),tick*STEP+20)
                    if row['final']:
                        self.assertEqual(view.possible,ALL)
        self.assertFalse(any(obj.entries for obj in combined.history.values()))


if __name__=='__main__':
    unittest.main()
