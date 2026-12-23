"""Synthetic two-reference controls, independent of the captured data."""
import json
from unittest import TestCase

from metrics41 import AGE, EXTRA, OLD, MODES, PHASES, RULES, summary


def examples(modes=MODES, repeats=1):
    rows = []
    for mode in modes:
        for i in range(repeats):
            for j in range(5):
                sid = f'{mode}-{i}-{j}'
                for v in range(2):
                    for t in range(2):
                        op = (j+v)%5+1
                        q = 'q'+str(op) if t else 'q0'
                        key = [sid,'epoch',str(t),f'{sid}-{t}-{v}',str(v+1)]
                        rows.append(dict(mode=mode,key=key,op=op,q=q,use=q,aligned=True,
                                         same=not v,equal=not t,previous_age=3,issue=5,
                                         receipt=7,age=9,answers={rule:[q] for rule in RULES}))
    return rows


class Metrics(TestCase):
    def test_strata(self):
        report = summary(examples())
        json.dumps(report,allow_nan=False)
        for group,modes in [('old',OLD),('extra',EXTRA),('full',MODES)]:
            x,n = report[group],len(modes)
            self.assertEqual((x['sessions'],x['operations']),(5*n,20*n))
            self.assertEqual(x['timing']['added']['p95'],6)
            self.assertEqual(x['cells'],dict(both=10*n,neither=10*n,supplier_only=0,consumer_only=0))
            for ref in ('q','use'):
                for rule in RULES:
                    y = x[ref][rule]
                    self.assertTrue(y['passed'])
                    self.assertEqual(y['counts']['same'],[10*n,0,0])
                    self.assertEqual(y['counts']['equal'],[10*n,0,0])
                    self.assertEqual(y['counts']['aligned_q1'],[2*n,0,0])
                    self.assertEqual(y['transitions']['by_pair']['q1->q2'],[n,n])

    def test_distinct_references_and_paired_costs(self):
        rows = examples()
        for i in (0,1):
            r = rows[i]
            r['use'] = rows[1-i]['q']
            r['answers'].update(demand=[r['use']],agreement=['q0','q1'])
        rows[0]['aligned'] = False  # prior alignment can also diverge from later use
        x = summary(rows)['old']
        self.assertEqual(x['cells']['supplier_only'],1)
        self.assertEqual(x['cells']['consumer_only'],1)
        self.assertEqual(x['use']['previous']['confusion']['q1']['q0'],1)
        self.assertEqual(x['q']['demand']['counts']['misaligned'],[0,1,0])
        self.assertEqual(x['q']['demand']['counts']['consumer_only'],[0,1,0])
        self.assertEqual(x['use']['demand']['counts']['consumer_only'],[1,0,0])
        self.assertEqual(x['use']['agreement']['counts']['supplier_only'],[0,0,1])
        self.assertEqual(x['q']['paired']['demand'][OLD[0]][0],[18,2,0])
        self.assertEqual(x['use']['paired']['demand'][OLD[0]][1],[2,0,0])
        self.assertEqual(x['use']['paired']['agreement'][OLD[0]][1],[0,0,2])
        self.assertTrue(x['use']['demand']['passed'])
        self.assertFalse(x['q']['demand']['passed'])
        self.assertEqual(x['use']['demand']['transitions']['by_mode'][OLD[0]],[4,4])

    def test_deadline_and_prior_receipt(self):
        rows = examples()
        for r in rows[:2]:
            r['age'] = AGE
            r['answers'].update(demand=list(PHASES),agreement=list(PHASES))
        x = summary(rows)['old']
        self.assertEqual(x['timing']['age']['late'],2)
        self.assertEqual(x['timing']['new_late'],2)
        self.assertTrue(x['q']['previous']['passed'])
        self.assertFalse(x['q']['demand']['passed'])
        self.assertEqual(x['use']['demand']['counts'][OLD[0]+'_q1'],[1,0,1])
        self.assertEqual(x['use']['demand']['transitions']['by_mode'][OLD[0]],[4,5])
        rows[0]['answers']['agreement'] = ['q0']
        with self.assertRaises(ValueError):
            summary(rows)

    def test_exact_budget_per_role_per_mode(self):
        rows = examples(EXTRA,10)
        group = [r for r in rows if r['mode']==EXTRA[0] and r['use']=='q2']
        group[0]['answers']['demand'] = ['q0']
        for r in group[1:4]:
            r['answers']['demand'] = ['q0','q2']
        x = summary(rows)['extra']['use']['demand']
        self.assertEqual(x['counts'][EXTRA[0]+'_q2'],[16,1,3])
        self.assertTrue(x['passed'])
        group[1]['answers']['demand'] = ['q0']
        x = summary(rows)['extra']['use']['demand']
        self.assertEqual(x['passed_phases'],list(PHASES))
        self.assertNotIn(EXTRA[0],x['passed_modes'])
        self.assertFalse(x['passed'])

    def test_changes_gate(self):
        rows = examples(EXTRA,5)
        for mode in EXTRA:
            for q in PHASES[1:]:
                for version in ('1','2'):
                    group = [r for r in rows if r['mode']==mode and r['q']==q and r['key'][4]==version]
                    group[int(version)-1]['answers']['demand'] = ['q0',q]
        result = summary(rows)['extra']['q']['demand']
        self.assertEqual(result['passed_modes'],list(EXTRA))
        self.assertFalse(result['passed'])
        self.assertEqual(result['transitions']['changes']['both'],15*len(EXTRA))

    def test_alignment_and_clock_checks(self):
        for k,value in [('age',4),('aligned',1),('op',True),('use','q4')]:
            rows = examples()
            rows[0][k] = value
            with self.assertRaises(ValueError):
                summary(rows)
        rows = examples(OLD)
        self.assertFalse(summary(rows)['full']['use']['demand']['passed'])
        with self.assertRaises(ValueError):
            summary(rows[:-1])
        rows[2],rows[3] = rows[3],rows[2]
        with self.assertRaises(ValueError):
            summary(rows)
