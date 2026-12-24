"""Cross-check prefix replay, transport and evidence isolation with local observations."""
from itertools import product
from pathlib import Path
import random
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score104
from receiver104 import changes, failure
from choose104 import select, RULES
from live104 import Combined
from measure104 import perturb, pack, sha256
from phase_history import Evidence, HistoryMonitor, HistoryReceiver, HISTORY
from phase_monitor import STEP, ALL
from phase_early import Early
from test_live98 import row
from test_monitor102 import convert


class HistoryTests(unittest.TestCase):
    def test_prefix_independent_selection(self):
        for mode in HISTORY:
            for seq in product(((4,4,9000),(4,6,10000),(6,6,-1),(6,5,12000),
                                (5,6,900000),(6,6,11000),(0,0,500)), repeat=4):
                base = Early('both')
                verify = Evidence(mode)
                log, seen = [], {}
                for i,(current,onset,p) in enumerate(seq):
                    log.append([0]*3+[current,onset]+[0]*17+[p])
                    last = i == len(seq)-1
                    reply = base.update(('a','b'), i+4, current, onset, 0, final=last)
                    for start,q,_ in verify.apply(('a','b'), i+4, current, onset, p, reply,
                                                  final=last, available=True):
                        self.assertNotIn(start-4,seen)
                        self.assertEqual(select(log,start-4,mode),(i,q))
                        seen[start-4] = i,q
                self.assertFalse(verify.past)
                self.assertEqual(seen,{j:select(log,j,mode) for j in range(len(log))})

    def test_interleaving_and_cutoffs(self):
        def result(mode, seq):
            e = Evidence(mode)
            out = []
            for t, value in enumerate(seq,4):
                for key, p in ((('s','t'),value), (('s','u'),0)):
                    v = e.apply(key,t,4,4,p,[(t,4,'observed')],available=True,final=False)
                    if key[1]=='t':
                        out.append(v[0][1])
                    else:
                        self.assertEqual(v[0][1],4)
            return out
        self.assertEqual(result('sustained',[9000,9000,9000,8999]),[4,4,6,4])
        self.assertEqual(result('echo',[10000,9999,10000,10001]),[4,4,6,4])
        self.assertEqual(result('linked',[9000,9000,9000]),[4,4,6])

    def test_no_link_on_invalidated_history(self):
        for gap in ('unavailable','missing','disagree','none','skip'):
            e = Evidence('linked')
            def send(t,x,y,p,available=True):
                return e.apply(('a','b'), t, x, y, p, [(t-2,6,'uncertain')],
                               final=False, available=available)[0][1]
            send(6,5,6,900000)
            if gap == 'missing':
                send(7,6,6,-1)
            if gap == 'unavailable':
                send(7,6,6,0,False)
            if gap == 'disagree':
                send(7,4,6,0)
            if gap == 'none':
                send(7,6,6,9000)
            self.assertEqual(send(8,6,5,15000),5 if gap=='none' else 6)

    def test_no_promotion_at_aborted_request(self):
        e = Evidence('linked')
        row = [(5,6,'no_followup')]
        self.assertEqual(e.apply(('a','b'), 6, 5, 5, 800000, row, final=True, available=True),row)

    def test_invalid_support(self):
        e = Evidence('sustained')
        for p in (True,123.0,-1,1000001):
            with self.assertRaises(ValueError):
                e.apply(('a','b'),4,4,4,p,[],final=False,available=True)
        self.assertFalse(e.past)

    def test_transport(self):
        engine = Combined()
        monitors = {m:HistoryMonitor(m) for m in HISTORY}
        receivers = {m:HistoryReceiver(m) for m in HISTORY}
        for tick in range(4,28):
            for task in ('a','b'):
                r = row(tick,task,final=tick==27,traffic=True,
                        missing='auth' if tick==10 and task=='a' else None)
                expected = engine.update(r)
                for m,monitor in monitors.items():
                    msg = monitor.update(convert(r))
                    self.assertEqual(msg['mode'],m)
                    self.assertEqual(msg['responses'],list(map(list,expected['responses'][m])))
                    view = receivers[m].receive(msg,tick*STEP)
                    if tick==27 or tick==10 and task=='a':
                        self.assertEqual(view.possible,ALL)
        self.assertTrue(all(not v.evidence.past for v in monitors.values()))

    def test_gap_expiry_and_wire_identity(self):
        rx = HistoryReceiver('sustained')
        def msg(t):
            return dict(session='s'*12,task='t'*12,mode='sustained',tick=t,final=False,
                        source='observed',responses=[[t,4,'observed']])
        for bad in ('cautious','linked','agree'):
            with self.assertRaises(ValueError):
                rx.receive(dict(msg(4),mode=bad),4*STEP)
        self.assertEqual(rx.receive(msg(4),4*STEP).possible,(4,))
        self.assertEqual(rx.current('s'*12,'t'*12,9*STEP).reason,'expired')
        self.assertEqual(rx.receive(msg(10),10*STEP).reason,'delivery_gap')
        self.assertEqual(rx.receive(msg(11),11*STEP).possible,(4,))

    def test_clock_and_seals(self):
        samples = [[1,2,4,4,800000,9000] for _ in range(477)]
        hashes = {m:sha256(pack([[i,6 if m in ('sustained','linked') and i>=2 else 4]
                                  for i in range(477)])).hexdigest() for m in RULES}
        # The final two continuing requests in agree lack two follow-up samples.
        hashes['agree'] = sha256(pack([[i,4] if i<4 else [min(i+2,476),4 if i<=474 else 6]
                                       for i in range(477)])).hexdigest()
        hashes['three'] = hashes['agree']
        samples[0][1] = 60_000_000
        x = score104.unroll(samples,hashes,[])
        self.assertEqual(x['both'][1][1],260000002)
        with self.assertRaises(ValueError):
            score104.unroll(samples,dict(hashes,echo='bad'),[])
        with self.assertRaises(ValueError):
            score104.unroll(samples[:-1],hashes,[])
        samples[0][1] = 0
        with self.assertRaises(ValueError):
            score104.unroll(samples,hashes,[])

    def test_change_only_delivery(self):
        events = [dict(index=i,received_s=0.) for i in range(100)]
        choices = []
        for mode in ('random','blocks'):
            def run():
                return perturb(events,mode,random.Random(1042026),random.Random(1042027))
            v = run()
            self.assertEqual(v,run())
            times = [e['received_s'] for e in v]
            self.assertEqual(times,sorted(times))
            self.assertTrue(all(0 <= t <= .05 for t in times))
            choices.append({e['index'] for e in v})
        self.assertEqual(len(choices[1]),90)
        self.assertNotEqual(*choices)
        self.assertTrue(all(e['received_s']==0 for e in events))

    def test_batch_keeps_only_the_latest_request(self):
        old = [(0,2*STEP,6,2,6),(STEP,2*STEP,5,1,5),(2*STEP,3*STEP,6,1,6)]
        new = [(0,2*STEP,5,2,5),(STEP,2*STEP,5,1,5),(2*STEP,3*STEP,5,1,5)]
        c = changes([-1,3*STEP],[5,0],old,new,True)
        self.assertEqual((c['changes'],c['superseded'],c['active_q0'],c['active_q5']),
                         (2,1,1,0))
        with self.assertRaises(ValueError):
            changes([-1],[5],new,old,True)

    def test_q2_transition_and_deadline(self):
        sample = [(s,s+1,0,0,0) for s in range(3)] + [(3*STEP,4*STEP,1,1,1)]
        c = failure([0,4*STEP],[1,2],sample)
        self.assertEqual((c['n'],c['wrong'],c['since_last_cut'],c['correct_at_request']),
                         (1,1,1,1))
        old = [(STEP,6*STEP,6,2,6)]
        new = [(STEP,6*STEP,5,2,5)]
        c = changes([0],[5],old,new,True)
        self.assertEqual((c['request_hit'],c['expired'],c['active_q5']),(1,1,0))
