"""Owner checks and constraints on offline replay. Original logs stay with the data owner."""
import unittest
import score138b as s
from phase_request_history import ALL, Query, Estimate, LIMIT
from phase_request_preview import Proposal, consume


class PreviewTest(unittest.TestCase):
    def test_loss_and_conflict(self):
        q = Query('same','a',12,'GET')
        other = q._replace(before='b')
        for k in range(6):
            packet = Proposal(other,9,Estimate(1<<k,1<<k))
            self.assertEqual(consume(packet,q,10,11,live=True),ALL)
            self.assertEqual(consume(packet,other,10,11,live=True),1<<k)
            self.assertEqual(consume(packet,None,10,11,live=True),ALL)
            self.assertEqual(consume(packet,other,10,11,live=False),ALL)
            self.assertEqual(consume(packet,other,10,9+LIMIT,live=True),ALL)
            self.assertEqual(consume(packet,other,11,10,live=True),ALL)

    def test_no_singleton_on_bad_value(self):
        q = Query('call','a',1,'GET')
        for value in (None,1,Estimate(),Estimate(0),Estimate(True),Estimate(3)):
            packet = Proposal(q,9,value)
            self.assertEqual(consume(packet,q,10,11,live=True),ALL)

    def test_raw_measured_sizes_and_pins(self):
        data = s.read('result138b')
        self.assertEqual(s.digest(s.HERE/(s.b.COST+'.json')),s.PIN)
        self.assertEqual(data['capture'],s.PIN)
        self.assertEqual(data['source'],s.digest(s.Path(s.__file__)))
        costs = [row for entry in s.read(s.b.COST)['runs'] for row in s.b.unpack(entry[1])]
        self.assertEqual(len(costs),6088)
        self.assertEqual(data['elapsed_ns']['checked_minus_direct'],
                         s.clock_summary([y-x for x,y in costs]))
        for j,k in enumerate(('direct','checked')):
            self.assertEqual(s.clock_summary([v[j] for v in costs]),data['elapsed_ns'][k])
            self.assertEqual(data['counts'][k]['right'],5892)
            self.assertEqual(data['matched'][k]['n'],328)
        self.assertEqual(data['counts']['wrong']['unknown'],4497)
        self.assertEqual(data['counts']['common']['excluded'],3404)


if __name__ == '__main__':
    unittest.main()
