"""Synthetic comparison of the independent selector and the live task scheduler."""
from itertools import product
from pathlib import Path
import random
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
sys.path.insert(0,str(HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'))
import pair102 as replay
from paired101 import choose as previous
from phase_early import Early

KEY = ('session','task')
LIVE = ('agree','three','four','both','persistent')


def rows(values):
    return [[0,0,0,q,o] for q,o in values]


def collect(state,key,i,log,out,available=True):
    final = i==len(log)-1
    replies = state.update(key,i+4,*log[i][3:5],0,available=available,final=final)
    for reply in replies:
        idx = reply.request-4
        if idx in out or not idx<=i<=idx+2:
            raise AssertionError('duplicate or misbound reply')
        out[idx] = (i,reply.code)
    return replies


class Limited:
    """Provide full nominal length but fail on access beyond the first reply."""
    def __init__(self,log,last):
        self.log,self.last = log,last

    def __len__(self):
        return len(self.log)

    def __getitem__(self,i):
        if not 0<=i<=self.last:
            raise AssertionError('read outside prefix')
        return self.log[i]


class Prefix(unittest.TestCase):
    def test_acceleration_requires_the_named_phase(self):
        for q,permitted in [(3,('read','three','both')),(4,('four','both'))]:
            log = rows([(q,6),(0,0),(0,0),(6,6),(q,q),(q,q),(q,q)])
            for mode in replay.RULES:
                k,v = replay.choose(log,4,mode)
                self.assertEqual(v,q)
                self.assertEqual(k==4,mode in permitted)
            log[3][3] = q
            self.assertEqual(replay.choose(log,4,'persistent'),(4,q))

    def test_second_tick_and_conflict(self):
        base = [(4,6)]*4
        for first in (4,6):
            seq = rows(base+[(first,6),(4,4),(4,6)])
            for m in ('agree','read','three'):
                self.assertEqual(replay.choose(seq,4,m),(6,4))
            for m in ('both','four'):
                self.assertEqual(replay.choose(seq,4,m),(5,4))
            self.assertEqual(replay.choose(seq,4,'persistent'),(5 if first==4 else 6,4))
        for m in replay.RULES:
            self.assertEqual(replay.choose(rows([(3,6),(4,4)]),0,m),(1,6))
            self.assertEqual(replay.choose(rows([(6,6),(3,4)]),0,m),(1,3 if m=='read' else 6))

    def test_no_read_past_decision(self):
        for a,b,c in product(range(7),repeat=3):
            for onset in (3,4,6):
                log = rows([(a,6),(6,6),(5,5),(a,0),(a,onset),(b,onset),(c,c)])
                for mode in replay.RULES:
                    k,q = replay.choose(log,4,mode)
                    self.assertIn(k,(4,5,6))
                    self.assertEqual(replay.choose(Limited(log,k),4,mode),(k,q))
                    self.assertEqual(replay.choose(log[:k+1],4,mode),(k,q))

    def test_all_methods_on_overlapping_queries(self):
        rng = random.Random(102)
        log = rows([(a,a if rng.randrange(2) else rng.randrange(7))
                    for a in (rng.randrange(7) for _ in range(2500))])
        for mode in replay.RULES:
            expected = {i:replay.choose(log,i,mode) for i in range(len(log))}
            if mode in ('agree','read'):
                self.assertEqual(expected,{i:previous(log,i,mode) for i in range(len(log))})
            if mode in LIVE:
                state = Early(mode)
                got = {}
                for i in range(len(log)):
                    collect(state,KEY,i,log,got)
                self.assertEqual(got,expected)
                self.assertFalse(state.active)

    def test_bad_arguments(self):
        for i,name in [(-1,'agree'),(True,'three'),(1,'four'),(0,'invalid')]:
            with self.assertRaises(ValueError):
                replay.choose(rows([(6,6)]),i,name)


class Lifecycle(unittest.TestCase):
    def test_final_flush_and_closed_key(self):
        for mode in LIVE:
            state = Early(mode)
            log = rows([(6,6),(6,6)])
            got = {}
            self.assertEqual(collect(state,KEY,0,log,got),[])
            replies = collect(state,KEY,1,log,got)
            self.assertEqual(got,{0:(1,6),1:(1,6)})
            self.assertTrue(all(r.reason=='no_followup' for r in replies))
            self.assertFalse(state.active)
            with self.assertRaises(ValueError):
                state.update(KEY,4,3,3,0)

    def test_missing_source_invalidates_pending_and_resets_history(self):
        for mode in LIVE:
            state = Early(mode)
            got = {}
            log = rows([(4,6),(6,6),(4,4),(0,0),(4,4)])
            for i in range(2):
                self.assertEqual(collect(state,KEY,i,log,got),[])
            answers = collect(state,KEY,2,log,got,available=False)
            self.assertEqual(got,{0:(2,6),1:(2,6),2:(2,6)})
            self.assertTrue(all(r.reason=='missing_source' for r in answers))
            for i in range(3,5):
                collect(state,KEY,i,log,got)
            self.assertEqual(got[3],(3,0))
            self.assertEqual(got[4],(4,4))

    def test_interleaving_and_local_gap(self):
        other = ('session','second')
        third = ('second','task')
        logs = {KEY:rows([(6,6),(4,6),(6,6),(0,0),(4,4)]),
                other:rows([(0,0),(6,6),(4,4),(4,6),(4,4),(4,4),(4,6)]),
                third:rows([(3,3),(3,3),(3,3),(6,6),(3,3),(6,6)])}
        for mode in LIVE:
            state = Early(mode)
            got = {k:{} for k in logs}
            for i in range(7):
                for key in (list(logs) if i%2 else reversed(logs)):
                    if i<len(logs[key]):
                        collect(state,key,i,logs[key],got[key],available=(key,i)!=(KEY,2))
            for k in (other,third):
                self.assertEqual(got[k],{i:replay.choose(logs[k],i,mode) for i in range(len(logs[k]))})
            self.assertEqual(got[KEY],{0:(2,6),1:(2,6),2:(2,6),3:(3,0),4:(4,4)})
            self.assertFalse(state.active)


if __name__ == '__main__':
    unittest.main()
