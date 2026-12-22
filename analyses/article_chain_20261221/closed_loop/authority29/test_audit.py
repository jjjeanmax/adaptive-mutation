from copy import deepcopy
from itertools import product
from collections import Counter
import unittest

from audit import BASE, INDEX, archive, verify, collect, counts, ceiling


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows,*cls.tables = archive(BASE/'observed')

    def check_rejection(self,change,reason,condition='intact'):
        case = deepcopy(next(row for row in self.rows if row[0][-1]==condition))
        job = case[2]['jobs'][0]
        tx = job['tx']
        change(case[1]['issued'][tx],case[3]['receipts'][tx],case[2])
        with self.assertRaisesRegex(ValueError,reason):
            list(verify(*case,*self.tables,set()))

    def test_deadline(self):
        self.check_rejection(lambda o,r,ref:r['trace'].update(applied=r['ack']),'time')

    def test_actual_identity(self):
        self.check_rejection(lambda o,r,ref:o['grant'].update(identity=r['trace']['identity']),'grant','foreign')

    def test_actual_permission(self):
        self.check_rejection(lambda o,r,ref:o['grant'].update(allowed=not o['grant']['allowed']),'grant')

    def test_additional_effect(self):
        self.check_rejection(lambda o,r,ref:r['trace'].update(additional=r['ack']),'extra use','extra')

    def test_received_output(self):
        self.check_rejection(lambda o,r,ref:r['answers'].update(joint=[]),'delivery')

    def test_four_rules_and_deadlines(self):
        for i,node in enumerate(INDEX):
            rows = collect(BASE/node)
            self.assertEqual(counts(rows),[(2400,600,500,1300),(2400,591,494,1315)][i])
            self.assertEqual(counts(rows,'joint','first'),[(2400,800,300,1300),(2400,791,294,1315)][i])
            self.assertEqual(Counter(v['late'] for v in rows if v['late']),
                             [{},{'start':22,'arrival':6,'receive':1}][i])
            self.assertEqual(ceiling(rows)[1:],(1600,780))
            self.assertEqual(ceiling(rows,'first')[1:],(1800,1220))

    def test_bound_against_enumeration(self):
        rows = [dict(features=k,truth=t) for k,n,m in [(1,10,1),(2,15,2),(3,12,0)]
                for t in ['q0']*n+['q5']*m]
        best = 0
        for rules in product([None,'q0','q5'],repeat=3):
            values = [rules[v['features']-1] for v in rows]
            errors = sum(x is not None and x!=v['truth'] for x,v in zip(values,rows))
            if errors<=len(rows)//20:
                best = max(best,sum(x==v['truth'] for x,v in zip(values,rows)))
        self.assertEqual(ceiling(rows)[2],best)
