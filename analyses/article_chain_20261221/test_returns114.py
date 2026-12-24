"""Anonymous return evidence, isolation, source recovery and wire checks."""
import unittest
from random import Random
from copy import deepcopy
from measure114 import returns
from live114 import Combined, MODES, RULES, receiver, parse, pack, EXTRA
from phase_returns import ReturnMonitor, Returns, validate
from phase_monitor import STEP, ALL
from phase_recheck import RecheckMonitor
from test_corroboration106 import convert, stream_row, TICKS

MS = 1_000_000
KEY = ('s','t')
BASE = [[2,6,'uncertain']]


def apply(batch, x=3, y=6, mode='separate', replies=None, observed=True):
    return Returns(mode).apply(KEY,4,x,y,BASE if replies is None else replies,batch,
                               observed=observed,available=True,final=False)[0][1]


def ret(stamp, lane=0, status=200, lag=0):
    return [(stamp+lag)*MS,stamp*MS,lane,status]


class Evidence(unittest.TestCase):
    def test_pseudonyms_never_classify_a_caller(self):
        rows = [ret(20),ret(65,1),ret(81),ret(145)]
        self.assertEqual(apply(rows),3)
        self.assertEqual(apply([[a,t,200-i,s] for a,t,i,s in rows]),3)
        self.assertEqual(apply(rows,mode='pooled'),6)
        self.assertEqual(apply(rows,mode='denials'),6)
        self.assertEqual(apply(rows,observed=False),6)
        self.assertEqual(apply(rows,3,5),6)
        self.assertEqual(apply(rows,5,6),6)
        self.assertEqual(apply(rows,6,6),6)
        self.assertEqual(apply(rows,replies=[[3,6,'uncertain']]),6)

    def test_contradiction_and_delay(self):
        both = [ret(10),ret(20,1,401),ret(80),ret(100,1,403),ret(180)]
        self.assertEqual(apply(both),6)
        self.assertEqual(apply(both,2,2),6)
        self.assertEqual(apply([ret(70),ret(10,lag=100),ret(130)]),3)
        self.assertEqual(apply([ret(10),ret(59),ret(120)]),6)
        self.assertEqual(apply([ret(10),ret(60),ret(110)]),3)

    def test_disputed_only(self):
        blocked = [ret(30,2,401),ret(100,2,403)]
        self.assertEqual(apply(blocked,2,6),2)
        self.assertEqual(apply(blocked,2,1),6)
        for x,y,q,expect in [(1,1,1,1),(1,6,1,6),(6,2,0,0),(2,2,4,4)]:
            self.assertEqual(apply(blocked,x,y,replies=[[3,q,'observed']]),expect)
        self.assertEqual(apply(blocked,1,6,mode='successes',replies=[[3,1,'observed']]),1)

    def test_loss_resets_history_and_other_scope(self):
        obj = Returns('separate')
        for key in (KEY,('s','u')):
            obj.apply(key,4,6,6,[],[ret(10),ret(120)],observed=True,available=True,final=False)
        obj.apply(KEY,5,6,6,[],[],observed=True,available=False,final=False)
        for key,expected in [(KEY,6),(('s','u'),3)]:
            if key!=KEY:
                obj.apply(key,5,6,6,[],[],observed=True,available=True,final=False)
            out=obj.apply(key,6,3,6,[[4,6,'uncertain']],[ret(255)],observed=True,available=True,final=True)
            self.assertEqual(out[0][1],expected)
        self.assertFalse(obj.entries)

    def test_bounded_age(self):
        for lag,expect in ((0,3),(1,6)):
            obj=Returns('separate')
            for tick in range(4,10):
                out=obj.apply(KEY,tick,3,6,[[tick-2,6,'uncertain']],
                              [ret(20),ret(151)] if tick==4 else [ret(250-lag,lag=lag)] if tick==6 else [],
                              observed=True,available=True,final=False)
            self.assertEqual(out[0][1],expect)

    def test_reject_future_leaks(self):
        for bad in ([ret(200)], [ret(55),ret(50)], [ret(5,lag=-1)], [ret(12,True)],
                    [ret(0,-1)], [ret(5,status=1000)], [ret(5)+['agent']]):
            with self.assertRaises(ValueError):
                validate(bad,4)
        with self.assertRaises(ValueError):
            validate([ret(199)],5)

    def test_anonymize_after_delivery(self):
        raw = dict(clients=[dict(actor=l,status=200,time_s=t) for l,t in
                           [('u',0.15),('v',.16),('u',.165),('z',24.)]])
        batches=returns(raw, Random(5))
        self.assertFalse(batches[0]['regular'])
        self.assertEqual(batches[1]['regular'],[ret(150,lag=50),ret(160,1,lag=50),ret(165,lag=50)])
        for c in raw['clients']:
            c['actor']='new'+c['actor']
        self.assertEqual(batches,returns(raw,Random(5)))


class Wire(unittest.TestCase):
    def test_shared_and_standalone_answers(self):
        shared=Combined()
        independent={m:ReturnMonitor(m) for m in MODES}
        targets={m:receiver(m) for m in RULES}
        missing=ReturnMonitor()
        control=RecheckMonitor()
        for tick in TICKS:
            for job in 'ab':
                row=stream_row(tick,job,blind=job=='b' and tick==9)
                batch=[ret(tick*50-7,1,401 if tick<10 else 200)] if job=='a' else []
                extra={k:batch for k in ('regular',*EXTRA)}
                msg=parse(pack(shared.update(dict(row,returns=extra))))
                packet=convert(row)
                for m,engine in independent.items():
                    expected=engine.update(dict(packet,returns=batch,returns_available=True))
                    self.assertEqual(expected['responses'],msg['responses'][m])
                for m in EXTRA:
                    self.assertEqual(msg['responses'][m],msg['responses']['separate'])
                for m,target in targets.items():
                    view=target.receive(dict(expected,mode=m,responses=msg['responses'][m]),tick*STEP+20)
                    if row['final']:
                        self.assertEqual(view.possible,ALL)
                fallback=missing.update(dict(packet,returns=[],returns_available=False))
                self.assertEqual(fallback['responses'],control.update(packet)['responses'])
        self.assertFalse(any(obj.entries for obj in shared.history.values()))

    def test_bad_auxiliary_input_does_not_consume_a_cut(self):
        engine=ReturnMonitor()
        row=dict(convert(stream_row(4,'a')),returns=[ret(0)],returns_available=False)
        with self.assertRaises(ValueError):
            engine.update(deepcopy(row))
        self.assertEqual(engine.update(dict(row,returns=[]))['tick'],4)


if __name__=='__main__':
    unittest.main()
