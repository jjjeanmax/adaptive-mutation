"""Passive prefix tests with no real records, labels, or action controller."""
from itertools import product
from random import Random
import unittest
from live107 import Combined, RULES, pack, parse, receiver
from choose107 import select
from phase_recheck import MODES, Recheck, RecheckMonitor, RecheckReceiver
from phase_early import Early
from phase_corroboration import Corroboration
from phase_history import Evidence
from phase_access import Support
from phase_monitor import STEP, ALL
from test_corroboration106 import KEY, TICKS, stream_row, convert


def run(seq):
    b, e, a, c = Early('both'), Evidence('sustained'), Support('access'), Corroboration('repeated')
    channels = {m:Recheck(m) for m in MODES}
    seen = {m:{} for m in MODES}
    log = []
    for i,(current,onset,p) in enumerate(seq):
        args = KEY,i+4,current,onset,p
        flags = dict(final=i == len(seq)-1,available=True)
        log.append([0]*3+[current,onset]+[0]*17+[p])
        out = b.update(KEY,i+4,current,onset,0,**flags)
        for obj in (e,a,c):
            out = obj.apply(*args,out,**flags)
        for m,ch in channels.items():
            for request,answer,_ in ch.apply(*args,out,**flags):
                if request-4 in seen[m]:
                    raise AssertionError('duplicate')
                seen[m][request-4] = i,answer
    for m,ch in channels.items():
        if ch.entries or len(seen[m])!=len(seq):
            raise AssertionError('coverage')
        for i in range(len(seq)):
            if seen[m][i]!=select(log,i,m):
                raise AssertionError((seq,m,i,seen[m][i],select(log,i,m)))


class Checks(unittest.TestCase):
    def test_short_prefixes(self):
        symbols = [(1,1,1),(1,6,0),(6,1,0),(5,5,700000),(5,6,700000),(6,5,499999),
                   (6,6,500000),(6,6,-1),(4,6,10000),(0,0,0)]
        for size in (1,2,3):
            for seq in product(symbols,repeat=size):
                run(seq)

    def test_long_prefixes(self):
        rng = Random(107)
        for _ in range(120):
            run([(rng.randrange(7),rng.randrange(7),rng.randrange(1000001))
                 for k in range(75)])

    def test_confirmation_does_not_span_loss_or_tasks(self):
        engine = Recheck('confirm')
        for task in ('a','b'):
            engine.apply(task,4,5,5,800000,[],available=True,final=False)
        def last(task,tick):
            return engine.apply(task,tick,6,5,10000,[(tick-2,6,'uncertain')],
                                available=True,final=True)[0].code
        engine.apply('a',5,6,6,-1,[],available=False,final=False)
        self.assertEqual(last('a',6),6)
        self.assertEqual(last('b',5),5)
        self.assertEqual(last('c',5),6)
        self.assertFalse(engine.entries)

    def test_history_expires_and_missing_score_breaks_support(self):
        for age,missing,expect in ((9,False,5),(10,False,6),(9,True,6)):
            obj = Recheck('weighted')
            obj.apply(KEY,4,5,5,900000,[],available=True,final=False)
            for i in range(5,age+4):
                obj.apply(KEY,i,6,6,-1 if missing else 500000,[],available=True,final=False)
            got = obj.apply(KEY,age+4,6,6,500000,[(age+2,6,'uncertain')],available=True,final=True)
            self.assertEqual(got[0].code,expect)

    def test_outstanding_answer_is_not_dropped(self):
        for available,cur,why in [(False,6,'missing_source'),(True,1,'observed'),(True,5,'uncertain')]:
            obj=Recheck('confirm')
            self.assertEqual(obj.apply(KEY,6,1,6,0,[(5,1,'observed')],available=True,final=False),[])
            got=obj.apply(KEY,7,cur,6,0,[],available=available,final=True)
            self.assertEqual(got,[(5,1 if cur==1 else 6,why)])
            self.assertFalse(obj.entries)

    def test_separate_monitor_matches_worker(self):
        worker=Combined()
        monitor=RecheckMonitor()
        receivers={m:receiver(m) for m in RULES}
        for tick in TICKS:
            for job in 'ab':
                row=stream_row(tick,job)
                got=parse(pack(worker.update(parse(pack(row)))))
                self.assertEqual(set(got['responses']),set(RULES))
                target=monitor.update(convert(row))
                self.assertEqual(target['responses'],got['responses']['confirm'])
                self.assertEqual(target['source'],got['source'])
                for mode,handler in receivers.items():
                    msg=dict(target,mode=mode,responses=got['responses'][mode])
                    handler.receive(msg,tick*STEP+2)
                    if tick==TICKS[-1]:
                        self.assertEqual(handler.current(row['session'],row['task'],tick*STEP+3).possible,ALL)
        self.assertFalse(monitor.recheck.entries)
        self.assertTrue(all(not ch.entries for ch in worker.recheck.values()))
