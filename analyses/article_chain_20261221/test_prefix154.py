"""Protocol checks for passive pre-delivery comparisons only."""
from copy import deepcopy
import unittest

import prefix154 as a


class Compare(unittest.TestCase):
    def setUp(self):
        no, yes = 'no_change','switch_variant'
        self.row = dict(until=a.NEXT-1, cell='c2', forecast={'n':50},
                        actions=dict(K=[no,no], P=[yes,yes], D=[no,yes]),
                        inputs=[('additional','active',[dict(received_ns=50)]*5),
                                ('regular','quiet',[dict(received_ns=60)]*2)])
        self.group = [((None,'no_followup',list(range(6))),6,6,'no_followup',None),
                      (('quiet','immediate',[0]),0,0,'immediate',None)]

    def check_rows(self):
        return a.score([self.row]*144,[self.group]*144)

    def test_unavailable_not_success(self):
        result = self.check_rows()
        self.assertEqual(result['by_reference']['B_active']['None/no_followup'],144)
        counts = result['policy_agreement_before_receipt']
        self.assertEqual((counts['K/same_block'],counts['P/same_block'],counts['D/same_task']),
                         (144,0,144))

    def test_followup_receipt_grid_and_action_by_role(self):
        self.row['until'] = a.NEXT
        with self.assertRaises(ValueError):
            self.check_rows()
        self.group[0] = (('active','refreshed',[3]),6,6,'pending',3)
        self.group[1] = (*self.group[1][:-1],6)
        c = self.check_rows()['policy_agreement_before_receipt']
        self.assertEqual((c['D/same_block'],c['P/same_block'],c['K/same_task']),(144,0,144))

    def test_threshold_and_symmetric_order(self):
        self.group[0] = (('active','immediate',[3]),3,3,'immediate',None)
        self.row.update(cell='c1',forecast={'n':49})
        result = self.check_rows()
        self.assertEqual(result['policy_agreement_before_receipt']['K/same_block'],144)
        self.row['inputs'].reverse()
        self.group.reverse()
        new = self.check_rows()
        self.assertEqual(result['policy_agreement_before_receipt'],new['policy_agreement_before_receipt'])

    def test_boundary_and_invalid_shapes(self):
        row = deepcopy(self.row)
        row['inputs'][0][2].append({'received_ns':a.LIMIT})
        a.score([row]*144,[self.group]*144)
        row['inputs'][0][2][-1]['received_ns'] -= 1
        with self.assertRaises(ValueError):
            a.score([row]*144,[self.group]*144)
        with self.assertRaises(ValueError):
            a.score([row],[self.group])

    def test_disagreeing_label(self):
        self.group[0] = (('active','immediate',[0]),0,0,'immediate',None)
        with self.assertRaises(ValueError):
            self.check_rows()

    def test_inconsistent_internal_code(self):
        self.group[0] = (('quiet','immediate',[0]),3,3,'immediate',None)
        with self.assertRaises(ValueError):
            self.check_rows()

    def test_incomplete_shadow(self):
        self.row['actions']['D'].pop()
        with self.assertRaises(ValueError):
            self.check_rows()


if __name__ == '__main__':
    unittest.main()
