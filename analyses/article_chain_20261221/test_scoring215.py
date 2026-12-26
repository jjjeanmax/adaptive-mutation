from copy import deepcopy
import unittest
import score215 as s


class Audit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = s.p.c.read('live215')
        cls.data = [s.t.unpack(doc[name]) for name in ('observed','ledger','reference')]
        cls.result = s.report()

    def test_outcome(self):
        c = self.result['counts']['all']
        self.assertEqual((c['grid_correct'],c['local_correct'],c['same_as_task']),(320,224,64))
        self.assertEqual((c['q0_q1'],c['false_q1_if_uses_answer'],c['false_q1_if_mismatch']),
                         (320,256,256))
        used = self.result['use']
        self.assertEqual((used['groups'],used['opposed'],used['deterministic_ceiling']),(160,160,160))
        self.assertIsNone(self.result['incident_accuracy'])

    def test_clocks(self):
        for size,timely,tied,by_use,by_dispatch in [(1,125,35,103,33),(4096,120,40,105,28)]:
            c = self.result['counts']['rows_'+str(size)]
            self.assertEqual((c['timely'],c['tied_dispatch']),(timely,tied))
            self.assertEqual((c['timely_both'],c['timely_both_dispatch']),(by_use,by_dispatch))
            self.assertEqual(c['before_use'],160)
        self.assertFalse(self.result['diagnostic_only_passed'])

    def test_replay(self):
        f = self.result['fault_replay']
        for k in ('lost','partial','version','late','withdrawn','diagonal','replay'):
            self.assertEqual(f[k]['unknown'],320)
        self.assertEqual(f['off_path']['dependency_changed'],128)
        self.assertEqual(f['off_path']['agreement_changed'],64)

    def test_mismatch(self):
        for path in [(1,0,4),(1,0,1),(0,0,1,1,3,0,2),(0,0,1,1,7,1),
                     (0,0,1,1,1,1,3,1),(0,0,1,1,6),(2,0,5)]:
            records = deepcopy(self.data)
            node = records
            for key in path[:-1]:
                node = node[key]
            if path[-1]==6:
                node[6] = 0
            else:
                node[path[-1]] += 1
            with self.subTest(path=path), self.assertRaises(ValueError):
                s.audit(*records)

    def test_denominator(self):
        for i in range(3):
            records = deepcopy(self.data)
            records[i].pop()
            with self.assertRaises(ValueError):
                s.audit(*records)
