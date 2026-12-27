import json
import sqlite3
import unittest

import score244b as s
import live244b as x
from task_consumer_flow import basis, predict


class Arithmetic(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:',cached_statements=0)
        self.addCleanup(self.db.close)
        self.key = [11,5,21,3]

    def plan(self,expr):
        return x.compile_plan(self.db,'SELECT '+expr)

    def test_exact_coefficients(self):
        # Additional variants for functional verification, outside the series.
        expressions = [('(?1-?2)+(?1+?2)',(2,0,0)),
                       ('(?2+?1)+(?2-?1)',(0,2,0)),
                       ('(?1+2*?2)-(?2+?2)+8',(1,0,8)),
                       ('2*(?1+?2)-(?1+?1)',(0,2,0)),
                       ('7+?2+?1',(1,1,7)),
                       ('(?1+?2)-(?2+?1)',(0,0,0))]
        for expr,coeff in expressions:
            plan = self.plan(expr)
            self.assertEqual(basis(plan),coeff)
            for pair in [(3,5),(100,7),(-8,11)]:
                self.assertEqual(x.query(self.db,'SELECT '+expr,pair),
                                 coeff[0]*pair[0]+coeff[1]*pair[1]+coeff[2])

    def test_out_of_subset(self):
        for expr in ('?1*?2','?1/?2','CASE WHEN ?1 THEN ?2 ELSE 0 END','ABS(?1)+?2'):
            self.assertIsNone(basis(self.plan(expr)))
        stream = self.plan('?1+?2')
        self.assertIsNone(basis(stream[:-1]))
        self.assertIsNone(basis([[0,0,0,0]]))
        self.assertIsNone(basis([[0,0,1,0],[1,0,1,0]]))
        self.assertIsNone(basis([[0,0,1,0],[4,2,3,1],[8,0,0,0]]))
        self.assertIsNone(basis([[0,0,1,0],[42,0,0,0]]))

    def test_shortcut_not_an_identity(self):
        # A pair of valid equivalent rewrites with a second subtraction.
        # The single-subtraction shortcut is not applicable.
        for field,expr in ((2,'(?1+?2)-(?1-?2)+7'),(1,'(?1+?2)-(?2-?1)+7')):
            p = self.plan(expr)
            self.assertEqual(predict(p,self.key,[]),(field,0))
            self.assertEqual(sum(ins[0]==5 for ins in p),2)

    def test_owner_is_not_a_mechanism(self):
        p = self.plan('(?1+?2)+(?1-?2)')
        k = self.key
        for position in range(4):
            wrong = k.copy()
            wrong[position]+=1
            self.assertEqual(predict(p,k,[(wrong,1)]),(1,0))
        self.assertEqual(predict(p,k,[(k,1)]),(1,1))
        self.assertEqual(predict(p,k,[(k,2)]),(1,-1))
        self.assertEqual(predict(p,k,[(k,1),(k,2)]),(1,0))
        self.assertEqual(predict([],k,[(k,1)]),(0,0))
        self.assertEqual(predict(self.plan('?1+?2'),k,[(k,1)]),(3,0))


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.load()
        cls.results = s.score(cls.data)

    def test_integrity(self):
        saved = json.loads(s.OUT.read_bytes())
        self.assertEqual(saved.pop('archive'),s.digest(s.DEST))
        self.assertEqual(saved.pop('program'),s.digest(s.Path(s.__file__)))
        self.assertEqual(saved,self.results)

    def test_prefix_only(self):
        for row in self.data['rows']:
            prefix = {k:row[k] for k in ('plan','documents','key')}
            self.assertEqual(list(s.classify(prefix)),row['answer'])
            self.assertEqual(s.effect(row['arms']['flow']['base'],row['changed']),row['source'])
            actual = s.flow.basis(row['actual'])
            self.assertEqual(actual[row['source']-1],6 if row['form'] else 2)
            self.assertEqual(actual[2-row['source']],0)

    def test_bounds_and_failures(self):
        c = self.results['counts']
        limits = self.results['bounds']
        self.assertEqual(self.results['paired_twins'],256)
        self.assertEqual(limits['intact_frequency']['max_hits'],32)
        self.assertEqual(limits['intact_plan']['max_hits'],64)
        self.assertEqual(limits['intact_agreement_without_owner']['max_hits'],32)
        self.assertEqual(limits['intact_agreement_with_owner']['max_hits'],64)
        self.assertEqual(limits['role_from_all']['max_hits'],256)
        self.assertEqual(c['intact']['agreement_right'],64)
        self.assertEqual(c['wrong_plan']['wrong'],64)
        self.assertEqual(c['wrong_permission']['false_permit'],32)
        self.assertEqual(c['lost_plan']['unknown'],64)
        self.assertEqual(c['intact_256']['fits_right'],0)
        self.assertEqual(c['intact_8192']['fits_right'],32)

    def test_reject_modified(self):
        for key in ('changed','answer','owner'):
            data = s.load()
            row = data['rows'][0]
            row[key][1] += 5
            with self.assertRaises(ValueError):
                s.score(data)

    def test_posthoc_shortcut(self):
        # Not in the predeclared plan. The earlier opcode comparison
        # cannot rule out simpler signatures of these few expressions.
        rows = [r for r in self.data['rows'] if r['fault']=='intact']
        opcodes = []
        variables = []
        simple = []
        for r in rows:
            p = r['plan']
            opcodes.append((tuple(node[0] for node in p),r['source']))
            variables.append((tuple(node[1] for node in p if node[0]==2),r['source']))
            sub, = [j for j,node in enumerate(p) if node[0]==5]
            self.assertEqual([p[sub-2][0],p[sub-1][0]],[2,2])
            simple.append(p[sub-2][1]==r['source'])
        self.assertEqual(s.data_bound(opcodes)['max_hits'],32)
        self.assertEqual(s.data_bound(variables)['max_hits'],48)
        self.assertEqual(sum(simple),64)
