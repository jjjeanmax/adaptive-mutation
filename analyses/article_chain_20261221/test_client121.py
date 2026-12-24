"""Fictional two-part snapshot, strict cut and delayed answer checks."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import client121 as c

M=1_000_000
FULL=([False,False],[True,True])
PART=([False,True],[False,False])
MARK=([[[120*M,200],[140*M,200],[170*M,200],[190*M,200]],[[40*M,200]]],
      {k*M:k*M for k in (120,140,170,190,40)})
SERIES=[(200*M,205*M,None,0,1),(250*M,290*M,None,0,1)]


class Snapshot(unittest.TestCase):
    def test_strict_until_and_inclusive_phase_start(self):
        for start,count in ((170,1),(171,0),(190,0)):
            v=c.snapshot(MARK,FULL,200*M,start*M,True)
            self.assertEqual((v['fresh'],v['usable']),(count,count))

    def test_missing_other_lane_invalidates_new_mark(self):
        for loss in (PART,([True,False],[False,False]),([True,True],[False,False])):
            v=c.snapshot(MARK,loss,200*M,140*M,True)
            self.assertEqual((v['complete'],v['fresh'],v['lost_fresh'],v['usable']),(0,0,1,0))

    def test_full_snapshot_not_necessarily_usable(self):
        streams=([MARK[0][0],[]],MARK[1])
        for v in (c.snapshot(streams,FULL,200*M,140*M,True),
                  c.snapshot(MARK,FULL,200*M,140*M,False)):
            self.assertEqual((v['complete'],v['fresh'],v['usable']),(1,1,0))

    def test_applied_request_not_last_nominal_query(self):
        use=275*M
        view=next(c.a.active(SERIES,[use]))
        self.assertEqual(c.applied_index(SERIES,view,use),0)
        cells=[c.cell() for _ in range(6)]
        c.account(cells,([0,140*M],[1,2]),SERIES,[],MARK,[PART,FULL],[[1]*7,[1]*7],use,view)
        out=cells[2]['stable']
        self.assertEqual((out['earlier_grid_cut'],out['client_only'],out['neither']),(1,0,1))
        with self.assertRaises(ValueError):
            c.applied_index(SERIES,view,290*M)

    def test_no_use_of_current_at_earlier_request(self):
        cells=[c.cell() for _ in range(6)]
        c.account(cells,([0,200*M],[1,2]),SERIES,[],MARK,[FULL,FULL],[[1]*7,[1]*7],
                  225*M,(200*M,205*M,1))
        out=cells[2]['changed']
        self.assertEqual((out['client_only'],out['neither'],out['neither_even_complete']),
                         (0,1,1))

    def test_visible_in_both_channels(self):
        cells=[c.cell() for _ in range(6)]
        c.account(cells,([0,140*M],[1,2]),SERIES,[(180*M,150*M,'http')],MARK,[FULL,FULL],
                  [[1]*7,[1]*7],225*M,(200*M,205*M,1))
        out=cells[2]['errors']
        self.assertEqual((out['both'],out['main_only'],out['client_only'],out['neither']),
                         (1,0,0,0))


if __name__=='__main__':
    unittest.main()
