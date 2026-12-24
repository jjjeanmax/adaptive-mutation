"""Fictional data for two-channel origin accounting at application."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import origin122 as x

M=1_000_000
FULL=([False,False],[False,False])
HALF=([False,True],[False,False])


def fixture(cut=200*M,marks=(135,180,190),loss=FULL):
    lanes=[[[stamp*M,200] for stamp in marks],[]]
    stamps={stamp*M:stamp*M for stamp in marks}
    packet=x.z.make(lanes,cut,loss)['ten']
    return (lanes,stamps), (cut//x.s.STEP,[],packet,6,6,True)


class Origin(unittest.TestCase):
    def test_strict_server_cut_and_client_bound(self):
        streams,msg=fixture()
        events=[(200*M,180*M,'flow')]
        self.assertEqual(x.marks(events,streams,FULL,msg,180*M,200*M),('client_only',)*2)
        self.assertEqual(x.marks(events,streams,FULL,msg,181*M,200*M),('neither',)*2)
        events=[(199*M,180*M,'flow')]
        self.assertEqual(x.marks(events,streams,FULL,msg,180*M,200*M),('both',)*2)
        streams,msg=fixture(marks=(100,190))
        self.assertEqual(x.marks(events,streams,FULL,msg,180*M,200*M),('main_only',)*2)

    def test_no_incomplete_frame(self):
        streams,msg=fixture(loss=HALF)
        with self.assertRaises(ValueError):
            x.marks([],streams,HALF,msg,150*M,200*M)
        with self.assertRaises(ValueError):
            x.marks([],streams,FULL,msg,150*M,200*M)

    def test_old_client_mark_outside_model_window(self):
        streams,msg=fixture(1500*M)
        events=[(1430*M,1350*M,'http')]
        self.assertEqual(x.marks(events,streams,FULL,msg,100*M,1500*M),('both','main_only'))
        self.assertEqual(x.marks(events,streams,FULL,msg,200*M,1500*M),('main_only',)*2)

    def test_phase_changed_after_cut(self):
        table=x.table()
        ref=([0,202*M],[1,2])
        x.account([table],ref,225*M,200*M,1,('neither',)*2,'slower_agent')
        x.check(table)
        for k in ('changed_interval','right_at_cut','previous_phase','first_250_slow'):
            self.assertEqual(table[k],{'neither':1})
        with self.assertRaises(ValueError):
            x.account([table],ref,225*M,200*M,1,('both',)*2,'slower_agent')

    def test_reentry_does_not_count_as_stable(self):
        table=x.table()
        ref=([0,200*M,220*M],[0,2,0])
        x.account([table],ref,225*M,200*M,0,('neither',)*2,'nominal')
        self.assertEqual(table['changed_interval'],{'neither':1})
        self.assertEqual(table['proposed'],{'0':1})
        self.assertFalse(table['same_interval'])
        self.assertFalse(table['previous_phase'])

    def test_cut_boundaries_are_left_at_request_right_at_use(self):
        table=x.table()
        ref=([0,200*M],[2,0])
        x.account([table],ref,200*M,200*M,2,('neither',)*2,'slower_agent')
        self.assertEqual(table['right_at_cut'],{'neither':1})
        x.account([table],ref,450*M,425*M,2,('main_only',)*2,'slower_agent')
        self.assertEqual(table['first_250'],{'neither':1})
        self.assertEqual(table['previous_phase'],{'neither':1,'main_only':1})
        x.check(table)
        table['n']+=1
        with self.assertRaises(ValueError):
            x.check(table)


if __name__=='__main__':
    unittest.main()
