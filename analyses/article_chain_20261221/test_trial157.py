"""Cross-check totals and exercise the binding of phase estimates to proposed actions."""
from pathlib import Path
import json
import unittest

import trial157 as t


class Trial(unittest.TestCase):
    def setUp(self):
        self.phases = {'a': 'quiet', 'b': None}
        options = [dict(mode=m, actions=[
            dict(key=k, action='switch_variant' if m == 'P' else 'no_change',
                 phase=v if m=='F' else None) for k,v in self.phases.items()])
                   for m in 'KPF']
        self.d = dict(pilot_mode='F', shadow=options, assigned=list(options[-1]['actions']))

    def test_equal_control_actions_have_different_evidence(self):
        choices = t.actions(self.d,self.phases)
        self.assertEqual(choices['K'], choices['F'])
        self.assertNotEqual(choices['F'], choices['P'])

    def test_rejects_neighbour(self):
        with self.assertRaises(ValueError):
            t.actions(self.d,{'b':'quiet','a':None})

    def test_rejects_repeated_identifier(self):
        self.d['shadow'][2]['actions'][1]['key']='a'
        with self.assertRaises(ValueError):
            t.actions(self.d,self.phases)

    def test_rejects_selected_different_output(self):
        self.d['assigned']=self.d['shadow'][0]['actions']
        with self.assertRaises(ValueError):
            t.actions(self.d,self.phases)

    def test_saved_denominators(self):
        data=json.loads(Path(t.__file__).with_suffix('.json').read_bytes())
        self.assertEqual((data['kind'],data['source'],data['program'],data['plan']),
                         ('trial',t.TRIAL,t.PROGRAM,t.PLAN))
        c=data['counts']
        self.assertEqual(sum(c[m+'/blocks'] for m in 'KPF'),144)
        self.assertEqual(c['executed'],0)
        for group,n in (('A/running/',144),('B/running/',72),('B/completed/',72)):
            totals=[]
            for label in ('quiet','unknown','active'):
                key=group+label
                total=c.get(key,0)
                self.assertEqual(total,sum(c.get(m+'/'+key,0) for m in 'KPF'))
                self.assertEqual(total,sum(c.get(rate+'/'+key,0) for rate in ('high','low')))
                totals.append(total)
            self.assertEqual(sum(totals),n)
