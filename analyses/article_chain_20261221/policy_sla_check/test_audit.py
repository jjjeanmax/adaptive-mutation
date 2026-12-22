import json
import unittest

import audit


class ServiceCheck(unittest.TestCase):
    def test_strict_at_boundary(self):
        row = dict(action='a0', baseline=10, peak=100*audit.MS, extra=False, arm='keep',
                   completed=0, errors=0)
        data = audit.evaluate([row], {'all':row['peak']-10, 'a0':row['peak']-11})
        self.assertEqual(data['by_action']['a0']['above_first_global'],0)
        self.assertEqual(data['by_action']['a0']['above_first_action'],1)
        self.assertEqual(data['ordinary_by_policy']['keep']['lost_despite_strict'],1)
        row['peak'] += 1
        data = audit.evaluate([row], {'all':0, 'a0':0})
        self.assertEqual(data['by_action']['a0']['strict_sla_miss'],1)

    def test_unmatched_actions(self):
        pairs = [dict(arm=a, block=i, case='t', extra=False, action='a0', completed=0,
                      refresh=0, errors=0, peak=1)
                 for a in ('linked','reactive') for i in range(160)]
        self.assertEqual(audit.compare_updates(pairs)['a0']['pairs'],160)
        pairs[-1]['action']='aS'
        with self.assertRaises(ValueError):
            audit.compare_updates(pairs)

    def test_no_incomplete_groups(self):
        row=dict(spec=dict(policy='keep',cycle=1,block=1))
        with self.assertRaises(ValueError):
            audit.pair_blocks([row])
        with self.assertRaises(ValueError):
            audit.pair_blocks([row,row])

    def test_pilots(self):
        data = audit.pilots()
        expected = json.loads((audit.HERE/'result.json').read_bytes())
        del expected['r08']
        self.assertEqual(data, expected)
        self.assertEqual(data['first_margins_ns']['all'],1682070)
        rows=[r['by_action'] for r in data['pilots']]
        self.assertEqual([r['a0']['above_first_action'] for r in rows],[0,2,4])
        self.assertEqual([r['a0']['above_first_global'] for r in rows],[0,2,1])
        self.assertEqual(sum(r['lost_despite_strict'] for r in
                             data['pilots'][-1]['ordinary_by_policy'].values()),24)
