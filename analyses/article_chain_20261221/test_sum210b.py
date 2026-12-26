from copy import deepcopy
import unittest
import score210b as s


class CounterfactualAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = s.p.c.read('live210b')
        cls.sample = tuple(s.t.unpack(doc[k]) for k in ('observed','uses'))

    def test_limitations(self):
        doc = s.audit(*self.sample)
        self.assertEqual(doc['counts']['all']['composition'],1024)
        self.assertEqual(doc['counts']['different']['trial_q0'],0)
        self.assertEqual(doc['posthoc']['common']['false_match'],960)

    def test_reject_tamper(self):
        for path in [(0,0,1,2),(0,0,0,0,1,9),(0,0,0,0,3),(0,0,0,0,4,0),
                     (1,0,1),(1,0,2),(1,0,3)]:
            data = deepcopy(self.sample)
            field = data
            for key in path[:-1]:
                field = field[key]
            field[path[-1]] += 1000000000 if len(path)==6 and path[-2]==1 else 1
            with self.assertRaises(ValueError):
                s.audit(*data)
