import unittest

from phase_attribution import Attribution, Stamp, Route


class AttributionTests(unittest.TestCase):
    def setUp(self):
        self.a = Attribution('s',('a','b'))

    def route(self,tag='x',left='a',right='a',begin=5,cut=10,seen=1,actual=9):
        return self.a.assign(tag,begin,cut, Stamp('s',left,tag,seen),
                             Stamp('s',right,tag,actual))

    def test_equal_assignments_and_unknown_intent(self):
        self.assertEqual(self.route(),Route('a','matched'))
        # This is intentionally indistinguishable from agreeing on the wrong task.
        self.assertEqual(self.route('y','b','b'),Route('b','matched'))

    def test_conflict_cannot_be_repaired_with_future_information(self):
        self.assertEqual(self.route(right='b'),Route(None,'conflict'))
        self.assertEqual(self.route(cut=15),Route(None,'reused'))
        self.assertEqual(self.route('y',cut=15).task,'a')

    def test_clock_edges(self):
        self.assertEqual(self.route(seen=5,actual=5).reason,'matched')
        self.assertEqual(self.route('later',actual=10).reason,'late')
        self.assertEqual(self.route('past',seen=6).reason,'clock')
        self.assertEqual(self.route('early',actual=4).reason,'clock')
        self.assertEqual(self.route('future',begin=10).reason,'invalid_start')
        with self.assertRaises(ValueError):
            self.route('old',cut=9)

    def test_other_epoch_or_cross_call(self):
        for i,s in enumerate([Stamp('q','a','0',2),Stamp('s','a','0',2),Stamp('s','x','2',2)]):
            self.assertEqual(self.a.assign(str(i),5,8,s,Stamp('s','a',str(i),7)).reason,'scope')

    def test_other_task_continues(self):
        self.a.retire('a',4)
        self.assertEqual(self.route().reason,'retired')
        self.assertEqual(self.route('b2','b','b').task,'b')
        with self.assertRaises(ValueError):
            self.a.retire('a',11)

    def test_missing_and_invalid_records(self):
        self.assertEqual(self.a.assign('i',0,1,None,None).reason,'missing')
        self.assertEqual(self.a.assign('j',0,1,{},{}).reason,'invalid_record')
        self.assertEqual(self.route(seen=True).reason,'invalid_record')
        with self.assertRaises(ValueError):
            Attribution('s',('c','c'))
