"""Numerical checks of the diagnostic report. No private runs required."""
import json
import unittest

import pairs245 as p


class PairDiagnosis(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(p.OUT.read_bytes())
        cls.modes = cls.report['modes']

    def test_pins(self):
        self.assertIsNone(self.report['delivery'])
        self.assertIsNone(self.report['corporate'])
        self.assertEqual(set(self.modes), {'clean', 'both_bursts'})
        for name, pin in self.report['pins'].items():
            path = p.HERE/name
            if not path.is_file():
                path = p.a.h.old.a.LAB/name
            self.assertEqual(pin, p.digest(path), name)

    def test_same_time_is_not_same_owner(self):
        methods = ['GET','POST','GET']
        owners = [0,0,1]
        self.assertEqual(p.shape(methods,owners,0), ('two_mixed',True,True,2))
        self.assertEqual(p.shape(methods,owners,1), ('two_single',False,True,1))
        self.assertEqual(p.shape(methods[:2],owners[:2],0), ('one_mixed',True,False,2))
        for mode, data in self.modes.items():
            self.assertEqual(data['mixed_by_phase'], {'q0':646})
            self.assertEqual(data['all']['all']['standalone_change'], 0)
            for name, n, uncertain in [('one_single',226,28 if mode=='clean' else 32),
                                       ('two_single',126,18),('all',352,46 if mode=='clean' else 50)]:
                row = data['q3'][name]
                self.assertEqual((row['n'],row['uncertain'],row['excluded']), (n,uncertain,0))
                if name!='all':
                    self.assertEqual(data['q3_original_operations'][name]['n'], n)

    def test_distinct_reasons_for_three_pairs(self):
        for mode,data in self.modes.items():
            pairs = data['pairs']
            outcomes = pairs['outcomes']
            self.assertEqual(sum(r['n'] for r in outcomes.values()),524)
            self.assertEqual(sum(r['correct'] for r in outcomes.values()),497 if mode=='clean' else 483)
            for v in outcomes.values():
                self.assertEqual(v['n'], v['correct']+v['only_regular_failed']+
                                 v['only_phase_failed']+v['both_failed'])
            self.assertEqual(outcomes['q3']['without_extension'],1)
            self.assertEqual([(x['regular']['answer'],x['phase']['answer'])
                              for x in pairs['examples']], [(63,8),(63,25),(1,25)])
            for x in pairs['examples']:
                self.assertFalse(x['same_signature'] or x['same_registration'])
                self.assertEqual(x['phase']['raw'],8)
                age, scale = x['phase']['scale_ns']
                self.assertEqual(x['phase']['answer']==25, 10*age>=9*scale)
                if mode=='clean':
                    self.assertEqual(x['phase']['same_model_input'],dict(q0=11,q3=83,q4=9))

    def test_cost_of_narrowing(self):
        for data in self.modes.values():
            e = data['extension']
            self.assertEqual(e['changed'], {'q0':11,'q3':26,'q4':9})
            self.assertEqual(e['after'][3]['correct']-e['before'][3]['correct'],26)
            self.assertEqual(e['after'][0]['excluded']-e['before'][0]['excluded'],11)
            self.assertEqual(e['after'][4]['excluded'],9)
            self.assertEqual(e['after'][4]['n']//20,7)
            self.assertEqual(e['excess'], [0,0,0,0,2,0])
            self.assertEqual({row['index']:row['q4_excess'] for row in data['full_runs']},
                             {4:2,5:0,10:1,11:0})
            self.assertEqual(sum(data['expansion_bucket_sizes']),46)


if __name__ == '__main__':
    unittest.main()
