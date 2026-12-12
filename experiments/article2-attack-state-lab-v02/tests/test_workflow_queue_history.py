import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from workflow_queue_v2.runtime import CausalHistory


class CausalQueueHistory(unittest.TestCase):
    def setUp(self):
        self.h=CausalHistory()

    def add(self,slot,t,a,b=0,ok=True):
        self.h.receive({'slot':slot,'received_ns':t*1_000_000,'ok':ok,
                        'a':a,'b':b,'a_depth':a,'b_depth':b})

    def test_consumes_all_strictly_prior_receipts_and_zero_is_resource_local(self):
        self.add(0,1,3,2)
        self.add(1,5,1,1)
        self.add(2,9,0,1)
        self.assertEqual(self.h.at(9_000_000)['a_peak'],3)
        f=self.h.at(15_000_000)
        self.assertEqual((f['a_peak'],f['b_peak']),(0,2))
        self.add(3,17,1,0)
        self.assertEqual(self.h.at(19_000_000)['a_peak'],1)

    def test_failed_or_stale_or_skipped_slots_break_history(self):
        self.add(0,1,3)
        self.add(2,9,1)
        self.assertEqual(self.h.at(12_000_000)['a_peak'],1)
        self.add(3,13,3)
        self.add(4,17,None,None,False)
        self.assertIsNone(self.h.at(19_000_000))
        self.add(5,20,1)
        self.assertEqual(self.h.at(38_000_000)['a_peak'],1)
        self.assertIsNone(self.h.at(39_000_000))
        self.add(6,42,1)
        self.assertEqual(self.h.at(44_000_000)['a_peak'],1)

    def test_isolated_new_session_has_no_inherited_peak(self):
        self.add(0,1,3)
        self.assertEqual(self.h.at(12_000_000)['a_peak'],3)
        other=CausalHistory()
        self.assertIsNone(other.at(12_000_000))


if __name__=='__main__':
    unittest.main()
