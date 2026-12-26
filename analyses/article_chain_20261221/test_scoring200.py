import unittest

import predict200 as p
import score200 as s
import score200b as b
import score200c as stream
from stream200 import accept, HEADER
from collections import Counter


class AuditTest(unittest.TestCase):
    def test_tied_majority_does_not_force(self):
        self.assertEqual(p.forced(((5,5,0,0,0,0),(0,0,2,0,0,0),3)),7)

    def test_pair_certificate(self):
        old = ((63,63),(63,4))
        rows = [(0,1,1,3,63,3,2),(1,0,0,3,63,3,2)]
        self.assertEqual(s.revised(old,rows,0,1),((3,3),(63,4)))
        with self.assertRaises(ValueError):
            s.revised(old,rows[::-1],0,1)
        with self.assertRaises(ValueError):
            s.revised(old,[(1,1,1,3,63,3,2)],1,1)

    def test_aggregate_distinguishes_uncertainty(self):
        v = Counter()
        s.add(v,1,3,3)
        s.add(v,2,3,3)
        s.add(v,1,2,1)
        self.assertEqual(v,dict(n=3,correct=1,worst=0,excluded=1,max_excluded=2,wrong=0))

    def test_conflict_variant_only_widens_fixed(self):
        old = ((8,8),(2,8),(63,63))
        rows = [(j,3,2,2) for j in range(3)]
        pre = old[:2]+((3,3),)
        self.assertEqual(b.variant(rows,old,0,pre,'agreed'),((8,8),(2,8),(2,2)))
        self.assertEqual(b.variant(rows,old,0,pre,'union'),((10,10),(2,8),(2,2)))

    def test_receipt_requires_complete_ordered_frame(self):
        data = HEADER.pack(3,2)+bytes([1,63])
        self.assertEqual(accept(data,3,0),130)
        for msg in (data[:-1],data+b'X',data[:-1]+bytes([0]),data[:-1]+bytes([64]),b''):
            with self.assertRaises(ValueError):
                accept(msg,3,0)
        with self.assertRaises(ValueError):
            accept(data,4,0)

    def test_project_includes_serial_contention(self):
        batches = [(1,[(0,None,None)]),(4,[(1,None,None),(2,None,None)])]
        delays,total = stream.project([(1,2,3,10),(2,4,5,7)],batches,[1,2,3],0)
        self.assertEqual(delays,{0:2,1:11,2:11})
        self.assertEqual(total,67*(67+2)+3)
        with self.assertRaises(ValueError):
            stream.project([(1,3,2,10),(2,4,5,7)],batches,[1,2,3],0)
