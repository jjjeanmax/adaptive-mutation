"""Independent short-prefix and transport checks on artificial observations."""
from itertools import product
from pathlib import Path
import random
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live105 import Combined
from choose105 import select
from measure105 import perturb
from phase_access import Support, AccessMonitor, AccessReceiver, MODES
from phase_early import Early
from phase_history import Evidence
from phase_monitor import STEP, ALL
from test_live98 import row
from test_monitor102 import convert


KEY = ('session','job')
STATES = ((0,0,0),(1,6,0),(2,6,0),(6,2,0),(4,4,9000),(6,6,0),(6,6,-1))


class AccessTests(unittest.TestCase):
    def test_change_at_end_of_record_is_late(self):
        from score105 import effects, r
        cut = r.HORIZON-STEP
        for end in (r.HORIZON-1,r.HORIZON,r.HORIZON+1):
            before = [(cut,end,6,0,6)]
            after = [(cut,end,2,0,2)]
            d = effects([0,r.HORIZON+2*STEP],[2,3],before,after,'access')
            self.assertEqual(d['request_hit'],int(end<r.HORIZON))
            self.assertEqual(d['request_late'],int(end>=r.HORIZON))
            self.assertEqual(d['outside'],int(end>=r.HORIZON))

    def run_prefix(self, seq):
        base, history = Early('both'), Evidence('sustained')
        modes = {m:Support(m) for m in MODES}
        seen = {m:{} for m in MODES}
        log = []
        for i,(current,onset,p) in enumerate(seq):
            flags = dict(final=i == len(seq)-1,available=True)
            log.append([0]*3+[current,onset]+[0]*17+[p])
            initial = base.update(KEY,i+4,current,onset,0,**flags)
            args = KEY,i+4,current,onset,p
            fixed = history.apply(*args,initial,**flags)
            for m,rule in modes.items():
                for request,q,_ in rule.apply(*args,fixed,**flags):
                    j = request-4
                    self.assertNotIn(j,seen[m])
                    self.assertEqual(select(log,j,m),(i,q),(m,seq,j))
                    seen[m][j] = i,q
        self.assertFalse(history.past)
        self.assertFalse(base.active)
        for m,rule in modes.items():
            self.assertFalse(rule.entries)
            self.assertEqual(seen[m],{j:select(log,j,m) for j in range(len(seq))},(m,seq))

    def test_exhaustive_prefixes(self):
        for size in range(1,5):
            for seq in product(STATES,repeat=size):
                self.run_prefix(seq)
        for tail in STATES:
            self.run_prefix(((1,6,0),)*6+(tail,))

    def test_exact_six_and_interleaving(self):
        for mode in ('expire','access'):
            for interruption in ('missing','unavailable','different','none'):
                rule = Support(mode)
                for t in range(4,11):
                    for key in (KEY, ('session','other')):
                        stop = t==10
                        gap = t==6 and key==KEY
                        pair = (1,6,0)
                        if gap and interruption=='missing':
                            pair = (6,6,-1)
                        if gap and interruption=='different':
                            pair = (1,1,0)
                        ok = not (gap and interruption=='unavailable')
                        raw = [(t,1,'observed')] if ok and pair[0]==1 else []
                        got = rule.apply(key,t,*pair,raw,available=ok,final=stop)
                        stale = t>=9 and (key!=KEY or interruption=='none')
                        self.assertEqual(got,[(t,6,'competing')] if stale else raw)
                self.assertFalse(rule.entries)

    def test_only_confirm_second_phase_within_request(self):
        for values, expected in [
            (((6,2,0),(6,6,0),(2,6,0)),2),
            (((6,2,0),(6,6,-1),(2,6,0)),6),
            (((6,2,0),(6,6,0),(6,6,0)),6),
            (((6,6,0),(6,6,0),(2,2,0)),6),
            (((2,6,0),(1,6,0),(2,6,0)),6)]:
            x = Support('access')
            for t,pair in enumerate(values,4):
                sent = [(4,6,'uncertain'),(5,6,'uncertain'),(6,6,'no_followup')] if t==6 else []
                out = x.apply(KEY,t,*pair,sent,available=True,final=t==6)
            self.assertEqual([r[1] for r in out],[expected,6,6])
            self.assertFalse(x.entries)

    def test_renew_waits_once_then_closes(self):
        for current,available,expected in [(1,True,(4,1,'observed')),
                                           (0,True,(4,6,'uncertain')),
                                           (6,False,(4,6,'missing_source'))]:
            x = Support('renew')
            self.assertFalse(x.apply(KEY,5,1,6,0,[(4,1,'observed')],available=True,final=False))
            self.assertEqual(x.apply(KEY,6,current,6,0,[],available=available,final=True),[expected])
            self.assertFalse(x.entries)
        for start,final in ((4,False),(5,True),(6,True)):
            x = Support('renew')
            raw = [(start,1,'observed')]
            self.assertEqual(x.apply(KEY,6,1,6,0,raw,available=True,final=final),raw)

    def test_order_and_bad_inputs(self):
        x = Support('access')
        x.apply(KEY,4,0,0,0,[],available=True,final=False)
        for t,q,p in [(4,0,0),(6,0,0),(5,True,0),(5,0,-1),(5,7,0),(5,0,1000001)]:
            with self.assertRaises(ValueError):
                x.apply(KEY,t,q,0,p,[],available=True,final=False)
        x.apply(KEY,5,0,0,0,[],available=True,final=True)
        self.assertFalse(x.entries)

    def test_separate_monitors_match_combined(self):
        engine = Combined()
        monitors = {m:AccessMonitor(m) for m in MODES}
        clients = {m:AccessReceiver(m) for m in MODES}
        for tick in range(4,23):
            for task in ('a','b'):
                lost = task=='b' and tick==12
                r = row(tick,task,final=tick==22,traffic=True,missing='flow' if lost else None)
                expected = engine.update(r)
                for m,monitor in monitors.items():
                    msg = monitor.update(convert(r))
                    self.assertEqual(msg['mode'],m)
                    self.assertEqual(msg['responses'],list(map(list,expected['responses'][m])))
                    view = clients[m].receive(msg,tick*STEP)
                    if tick==22 or lost:
                        self.assertEqual(view.possible,ALL)
        self.assertTrue(all(not v.support.entries and not v.evidence.past for v in monitors.values()))

    def test_receiver_mode_and_deadline(self):
        rx = AccessReceiver('access')
        def wire(t):
            return dict(session='s'*12,task='t'*12,mode='access',tick=t,final=False,
                        source='observed',responses=[[t,1,'observed']])
        for mode in ('renew','sustained','expire'):
            with self.assertRaises(ValueError):
                rx.receive(dict(wire(4),mode=mode),4*STEP)
        self.assertEqual(rx.receive(wire(4),4*STEP).possible,(1,))
        self.assertEqual(rx.current('s'*12,'t'*12,9*STEP-1).possible,(1,))
        self.assertEqual(rx.current('s'*12,'t'*12,9*STEP).reason,'expired')
        self.assertEqual(rx.receive(wire(10),10*STEP).reason,'delivery_gap')
        self.assertEqual(rx.receive(dict(wire(11),responses=[[11,6,'competing']]),11*STEP).possible,ALL)

    def test_perturbation_against_independent_draws(self):
        records = [dict(index=i,received_s=0.) for i in range(250)]
        for mode in ('sporadic','markov'):
            rng = random.Random(1052026)
            if mode=='sporadic':
                expected = [i for i in range(len(records)) if rng.random()>=.1]
            else:
                up = rng.random()>=.1
                expected = []
                for i in range(len(records)):
                    if up:
                        expected.append(i)
                    if rng.random() < (1/45 if up else .2):
                        up = not up
            def draw():
                return perturb(records,mode,random.Random(1052026),random.Random(1052027))
            out = draw()
            self.assertEqual(out,draw())
            self.assertEqual(expected,sorted(e['index'] for e in out))
            times = [e['received_s'] for e in out]
            self.assertEqual(times,sorted(times))
            self.assertTrue(all(0 <= t <= .05 for t in times))
        self.assertTrue(all(e['received_s']==0 for e in records))


if __name__ == '__main__':
    unittest.main()
