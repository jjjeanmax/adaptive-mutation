import unittest

from phase_request_read_groups import GroupHistory, Prior, LIMIT
from test_phase_request_read_history import step, get, Link


class TestGroupHistory(unittest.TestCase):
    def test_equal_times_and_history_do_not_overcount(self):
        for reversed_links in (True,False):
            h = GroupHistory()
            step(h,0,'older',code=500)
            records = (get('r'),get('s',method='POST'))
            first,second = h.begin(1,records,complete=True)
            self.assertEqual(first,Prior(True,1,1,0))
            self.assertEqual(second,Prior(False,1,1,0))
            links = (Link('r','t'),Link('s','t'))
            self.assertTrue(h.close(links[::-1] if reversed_links else links,
                                    {'r':500,'s':404},verified=True))
            self.assertEqual(step(h,2,'x'),Prior(True,2,2,1))

    def test_same_time_failures_are_one_witness(self):
        h = GroupHistory()
        h.begin(0,(get('r'),get('s')),complete=True)
        self.assertTrue(h.close((Link('r','t'),Link('s','t')),{'r':500,'s':500},verified=True))
        self.assertEqual(step(h,1,'x').alternatives(),(False,True,True,True))

    def test_never_uses_concurrent_rotation_before_close(self):
        h = GroupHistory()
        step(h,0,'a','POST')
        v = h.begin(1,(get('b','n'),get('c')),complete=True)
        self.assertEqual(v,(Prior(),Prior(True,1,1,1)))
        self.assertTrue(h.close((Link('c','n'),Link('b','m')),{'b':501},verified=True))
        self.assertEqual(step(h,2,'after',owner='m'),Prior(True,2,2,1))
        self.assertEqual(h.begin(3,(get('old','n'),),complete=True),(None,))

    def test_empty_status_and_gap(self):
        h = GroupHistory()
        step(h,0,'x','POST')
        step(h,1,'y','POST')
        self.assertEqual(step(h,1+LIMIT,'z').alternatives(),(False,)*4)
        after = step(h,2+LIMIT*2,'other')
        self.assertEqual(after.alternatives(),(False,False,True,False))

    def test_unrelated_task_and_untrusted_close(self):
        h = GroupHistory()
        step(h,0,'x','POST')
        step(h,1,'y',code=404)
        self.assertEqual(step(h,2,'z',owner='other'),Prior())
        h.begin(3,(get('r'),),complete=True)
        self.assertFalse(h.close((Link('r','t'),),{},verified=False))
        self.assertEqual(h.begin(4,(get('x2'),),complete=True),(None,))
