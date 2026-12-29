import unittest

from test_phase_request_access_route import Stream
from phase_request_opening_order import OpeningOrder
from phase_request_two_lines import GAP


def fresh(seq=''):
    s = Stream()
    s.model = OpeningOrder()
    return s.prefix(seq)


class OpeningOrderTests(unittest.TestCase):
    def test_adjacent_is_required(self):
        for seq in ('OCHJ','OHCJ','OHHJ','OHJJ','OJ','OHH','OHC','HJ'):
            self.assertEqual(fresh(seq).act('C').signal,0)
        s = fresh('OHJ')
        self.assertEqual(s.act('C',mask=8),(8,8,9,1,9,1,1))
        self.assertEqual(s.act('C').fixed,1)
        self.assertEqual(s.act('C').fixed,25)
        self.assertFalse(s.model.stopped)

    def test_someone_elses_path_and_current_return(self):
        s = fresh('OHJ')
        key = s.name
        s.name = 'other'
        s.prefix('O')
        self.assertEqual(s.act('C').fixed,25)
        s.name = key
        self.assertEqual(s.act('R',status=401).fixed,1)
        self.assertEqual(s.act('C').fixed,25)

    def test_verified_denial_resets(self):
        s = fresh()
        s.act('O',status=401)
        self.assertEqual(s.prefix('OHJ').act('R').fixed,25)
        self.assertEqual(s.prefix('OHJ').act('J').fixed,1)

    def test_delay_and_recheck(self):
        s = fresh('O')
        self.assertEqual(s.act('C',delta=GAP+1,mask=2).second,2)
        self.assertEqual(s.act('C',delta=GAP,mask=2),(2,11,2,2,11,11,2))
        self.assertEqual(s.act('C',delta=GAP+1,mask=2).second,2)

    def test_partial_or_stale(self):
        for params in (dict(confirm=False),dict(status=401),dict(rotate=True)):
            s = fresh('O')
            s.act('C',**params)
            self.assertEqual(s.act('C',mask=2).second,2)
        for kwargs in (dict(changed=True),dict(delta=GAP+1),dict(service=1)):
            self.assertEqual(fresh('OHJ').act('C',**kwargs).signal,0)
        s = fresh('OHJ')
        s.receipts *= 2
        self.assertEqual(s.act('R',mask=32).fixed,32)
        self.assertTrue(s.model.stopped)

    def test_no_propagation_after_renewal(self):
        self.assertEqual(fresh('OHJO').act('H',mask=16).fixed,16)
        self.assertEqual(fresh('OHJR').act('C',mask=2).fixed,2)
        self.assertEqual(fresh('OHJC').act('R',mask=32).fixed,32)
