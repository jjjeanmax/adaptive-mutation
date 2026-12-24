"""Synthetic tests for online choices, clocks and the per-scope transport."""
from itertools import product
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live99 as live
import vote99
import grid99
from refresh99 import Refresh, STEP, ALL, MASK, replay
from score99 import score, blank, passed
from queued99 import receipt
from timed99 import timing
from test_live98 import row

KEY = ('session','task')


class Selection(unittest.TestCase):
    def test_grid_decisions_ignore_future(self):
        log = [[3,6,6,q,prev] for q,prev in ((0,6),(3,3),(3,6),(3,6),(4,6))]
        self.assertEqual(grid99.choose(log,1,'follow'),(3,3))
        self.assertEqual(grid99.choose(log[:4],1,'follow'),(3,3))
        self.assertEqual(grid99.choose(log,1,'control'),(1,3))
        self.assertEqual(grid99.choose(log,4,'late_extra'),(4,6))

    def test_grid_refuse_conflict_and_missing_current(self):
        self.assertEqual(grid99.follow([3,5],[3,5],5),6)
        self.assertEqual(grid99.follow([0,6,6],[6,6,0],6),0)
        self.assertEqual(grid99.follow([4,6,6],[6,6,0],6),6)
        self.assertEqual(grid99.follow([6,6],[6,6,6],6),6)
        self.assertEqual(grid99.follow([3,4],[3,4,4],4),6)

    def test_grid_accounting(self):
        data = [[100,0,0,0,0]+[1_000_000,0,0,0,0,0]*3 for _ in range(477)]
        tables = {name:grid99.group()['nominal'] for name in grid99.GRIDS}
        grid99.replay(data,[0],[0],True,tables)
        for g,group in tables.items():
            for m,rows in group.items():
                self.assertEqual(rows[0]['hit'],119)
                self.assertEqual(rows[0]['n'],120 if g=='initial' else 119)
                self.assertEqual(rows[0]['use_n'],119)

    def test_confirm_or_disagree(self):
        for result,third in [(4,4),(6,3),(6,5),(6,6)]:
            s = Refresh()
            self.assertIsNone(s.update(KEY,4,4,4).value)
            self.assertIsNone(s.update(KEY,5,4,6).value)
            ans = s.update(KEY,6,third,third)
            self.assertEqual((ans.request,ans.value),(4,result))

    def test_bounded_exhaustive(self):
        for m in MASK:
            for seq in product((0,3,4,5,6),repeat=3):
                answer = replay([[1,0,0,q,6] for q in seq],m)
                self.assertEqual(len(answer),1)
                j,v = answer[0]
                self.assertIn(v,(6,seq[j]))
                self.assertEqual(answer,replay([[1,0,0,q,6] for q in seq[:j+1]],m))

    def test_concurrent_scopes_and_lost_source(self):
        s = Refresh()
        b = ('session','other')
        for tick in range(4,8):
            s.update(KEY,tick,4,4)
            s.update(b,tick,1,1)
        self.assertIsNone(s.update(KEY,8,0,0).value)
        self.assertEqual(s.update(b,8,0,0).value,0)
        self.assertEqual(s.update(KEY,9,0,0,available=False).value,6)
        self.assertIsNone(s.update(b,9,6,6,available=False).request)
        for key in (b,KEY):
            s.update(key,10,6,6,final=True)
        self.assertFalse(s.active)

    def test_closure_and_bad_order(self):
        s = Refresh()
        for bad in [5,3,True]:
            with self.assertRaises(ValueError):
                s.update(KEY,bad,4,4)
        self.assertEqual(s.update(KEY,4,4,4,final=True).reason,'no_followup')
        self.assertFalse(s.active)

    def test_vote_four(self):
        self.assertIsNone(vote99.vote('candidate',[],[4],4))
        self.assertEqual(vote99.vote('candidate',[4],[4,4],4),4)
        self.assertIsNone(vote99.vote('late',[4],[4,4],4))
        self.assertEqual(vote99.vote('late',[4,4],[4,4,4],6),4)
        self.assertEqual(vote99.vote('candidate',[4,4],[4,4,5],5),6)
        self.assertEqual(vote99.vote('candidate',[4,6],[4,6,4],4),6)

    def test_vote_returns(self):
        self.assertIsNone(vote99.vote('candidate',[4],[0],0))
        self.assertIsNone(vote99.vote('candidate',[5,0],[0,0],6))
        self.assertEqual(vote99.vote('candidate',[5,0,0],[0,0,0],0),0)
        self.assertEqual(vote99.vote('candidate',[5,0,0],[0,0,0],6),6)
        self.assertEqual(vote99.vote('candidate',[2,6],[2,6,2],2),2)
        self.assertEqual(vote99.vote('candidate',[2,6],[2,6,0],0),6)


class Timings(unittest.TestCase):
    def test_delay_backlog(self):
        free = receipt(4,0,80_000_000)
        self.assertEqual(free,280_000_000)
        self.assertEqual(receipt(5,free,1),280_000_001)
        self.assertEqual(receipt(6,free,2),300_000_002)
        with self.assertRaises(ValueError):
            receipt(5,-1,1)

    def test_validate_stream_timing(self):
        data = [[4,7,0 if i%4==0 else -1] for i in range(477)]
        data[0][:2] = [70_000_000,80_000_000]
        expected = [(i,0) for i in range(0,477,4)]
        self.assertEqual(timing(data,expected)[1],[30_000_000])
        data[2][2] = 4
        with self.assertRaises(ValueError):
            timing(data,expected)

    def test_both_clocks_and_thresholds(self):
        c = blank()
        score(c,[0,201],[4,5],200,201,4,False,0,900)
        self.assertEqual((c[4]['late'],c[5]['use_wrong'],c[5]['use_5_as_4']),(1,1,1))
        self.assertTrue(passed(dict(n=20,hit=16,wrong=1),''))
        self.assertFalse(passed(dict(n=19,hit=16,wrong=1),''))
        self.assertFalse(passed(dict(n=0,hit=0,wrong=0),''))

    def test_real_model_final_and_invalid(self):
        engine = live.Stream()
        receiver = live.Receiver()
        invalid = dict(row(4),phase=2)
        with self.assertRaises(ValueError):
            engine.update(invalid)
        results = []
        for tick in range(4,10):
            ack = engine.update(row(tick,traffic=True,final=tick==9))
            results.append(receiver.update(ack,tick*STEP))
        self.assertEqual([x['request_ns'] for x in results if x['decision']],[4*STEP,8*STEP])
        self.assertEqual(results[-1]['possible'],list(ALL))
        with self.assertRaises(ValueError):
            engine.update(row(4))

    def test_steady_receipt_and_expiry(self):
        a = dict(session='s'*12,task='t'*12,kind='decision',decision=True,
                 final=False,tick=6,cut_ns=6*STEP,source_status='observed',
                 current=4,interval=4,possible=[4],request_ns=4*STEP,
                 deadline_ns=9*STEP,reason='refreshed')
        receiver = live.Receiver()
        self.assertEqual(receiver.update(a,9*STEP)['possible'],[4])
        self.assertEqual(receiver.update(a,9*STEP)['reason'],'superseded')
        self.assertEqual(live.Receiver().update(a,9*STEP+1)['reason'],'overdue')
        with self.assertRaises(ValueError):
            live.Receiver().update(dict(a,request_ns=5*STEP),9*STEP)
