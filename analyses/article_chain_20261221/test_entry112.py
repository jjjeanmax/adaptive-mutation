"""Task boundary conditions for the exploratory entry-only filter."""
import unittest
from entry112 import MODES, EntryDecision, prefix, causal
from phase_read_start import EntryMonitor, EntryReceiver
from phase_monitor import STEP
from test_pulse112 import triple, MS, stream_row, convert, TICKS
from choose112 import marks


class Checks(unittest.TestCase):
    def test_exact_ten_requests(self):
        for gap in (1,9,10,11):
            for m in MODES:
                obj=EntryDecision(m)
                for i in range(gap):
                    obj.apply('a',4+i,6,5 if not i else 6,510000,
                              [(4+i,5,'observed')],None,available=True,final=False)
                ans=obj.apply('a',4+gap,6,6,550000,[],1,available=True,final=False)
                self.assertEqual(len(ans),int(gap>10))
                ans=obj.apply('a',5+gap,6,6,0,[(4+gap,0,'observed'),(5+gap,0,'observed')],
                              None,available=True,final=True)
                self.assertEqual(len(ans),1+int(gap<=10))
                self.assertFalse(obj.last or obj.base.entries)

    def test_different_scope_and_gap(self):
        for m in MODES:
            obj=EntryDecision(m)
            obj.apply('a',4,5,6,510000,[(4,5,'observed')],0,available=True,final=False)
            self.assertEqual(obj.apply('b',4,6,6,510000,[],0,available=True,final=False)[0][1],5)
            obj.apply('a',5,6,6,-1,[(5,6,'missing_source')],None,available=False,final=False)
            self.assertNotIn('a',obj.last)

    def test_dispute_after_suppressed_acceleration(self):
        flags=[0]+[1]*9+[2,1]
        log=[[0]*3+[6,5 if i==0 else 6]+[0]*17+[600000] for i in range(12)]
        reference=[(i,5) for i in range(12)]
        reference[10]=(11,0)
        self.assertEqual(prefix(log,flags,reference,'entry')(log,10,'entry'),(11,6))
        self.assertEqual(prefix(log,flags,reference,'front')(log,10,'front'),(11,0))

    def test_prefix_and_stream(self):
        events=triple(190*MS)
        seq=[[0]*3+[6,6]+[0]*17+[510000] for _ in range(3)]
        ref=[(1,6),(2,6),(2,6)]
        results=causal(seq,events,ref)
        for m in MODES:
            fn=prefix(seq,marks(events,3),ref,m)
            self.assertEqual(results[m],{i:fn(seq,i,m) for i in range(3)})

    def test_monitors(self):
        for m in MODES:
            obj,target=EntryMonitor(m),EntryReceiver(m)
            for i in TICKS:
                for name in 'ab':
                    packet=obj.update(convert(stream_row(i,name)))
                    target.receive(packet,i*STEP+2)
            self.assertFalse(obj.history112.entries or obj.decision.last or obj.decision.base.entries)
