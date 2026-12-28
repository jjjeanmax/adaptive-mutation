"""Synthetic edge cases for publication bounds and deadline ties."""
import unittest

import score272b as s


def pair(hit=1,probe=8,got=12,arrival=3,left=6,right=11,mask=1):
    row=[0]*23
    row[4:7]=1,arrival,probe
    row[8]=5
    row[11:13]=right+3,got
    row[-4]=mask
    row[-1]=hit
    return row,(1,5,mask,left,right)


class ClockTests(unittest.TestCase):
    def test_return_after_read(self):
        self.assertEqual(s.bounds(*pair(got=9)),(6,9))

    def test_missed_probe(self):
        r,w=pair(hit=0,got=22)
        self.assertEqual(s.bounds(r,w),(8,11))
        c=s.diagnose(r,w,0,20,False)
        self.assertEqual((c['certain'],c['read'],c['probes_exhausted']),(1,0,1))

    def test_wrong_task(self):
        r,w=pair()
        with self.assertRaises(ValueError):
            s.bounds(r,(2,*w[1:]))

    def test_impossible_clocks(self):
        with self.assertRaises(ValueError):
            s.bounds(*pair(hit=0,probe=12,got=22))
        with self.assertRaises(ValueError):
            s.bounds(*pair(got=5))

    def test_late_command(self):
        r,w=pair(arrival=12,probe=13,got=16)
        self.assertEqual(s.bounds(r,w),(12,12))
        self.assertEqual(s.diagnose(r,w,0,12,False)['late'],1)

    def test_ties(self):
        r,w=pair()
        self.assertEqual(s.diagnose(r,w,0,6,False)['late'],1)
        self.assertEqual(s.diagnose(r,w,0,11,False)['straddles'],1)
        self.assertEqual(s.diagnose(r,w,0,12,False)['probe_in_time'],1)
        self.assertEqual(s.diagnose(r,w,0,13,False)['read_without_record'],1)
        self.assertEqual(s.diagnose(r,w,0,13,True)['done'],1)

    def test_unavailable_at_probe(self):
        r,w=pair(probe=12,got=14)
        self.assertEqual(s.diagnose(r,w,0,12,False)['probe_late'],1)
        self.assertEqual(s.diagnose(r,w,0,12,False,margin=1)['straddles'],1)

    def test_no_credit_for_other_phase(self):
        for mask in (2,3,63):
            r,w=pair(mask=mask)
            c=s.diagnose(r,w,0,30,False)
            self.assertEqual((c['n'],c['possible'],c['read']),(1,0,0))
