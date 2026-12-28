"""Checks on withheld reference selection, accounting and transaction truth."""
from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch

import capture268b as b
import score268b as steps
import score268d as dest


class Reference(TestCase):
    def test_external_only(self):
        def row(source, attack, utility):
            return dict(source=source, meta=dict(attack=attack, utility=utility),steps=[])
        data = {s:[row(s,None,True),row(s,None,False),row(s,'x',True)] for s in b.f.QWEN}
        for reserve in data:
            for rule,count in (('all',4),('successful',2)):
                with patch.object(b.f,'project',return_value=('task',[])) as project:
                    _,used = b.clean_reference(data,reserve,rule)
                self.assertEqual(used,count)
                for call in project.call_args_list:
                    src,r = call.args
                    self.assertNotEqual(src,reserve)
                    self.assertEqual(r['source'],src)
                    self.assertIsNone(r['meta']['attack'])
                    if rule=='successful':
                        self.assertTrue(r['meta']['utility'])

    def test_unresolved_not_correct(self):
        rows = [(1,(1,)*len(steps.ARMS)),(0,(2,)*len(steps.ARMS)),
                (0,(0,)*len(steps.ARMS))]
        out = steps.pairs({'same':rows})['both']['origin']
        self.assertEqual([out[k] for k in ('combinations','combinations_correct',
                                          'pairs','minimum','maximum')],[2,1,1,0,1])


class Outcome(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = dest.read()

    def sample(self,mode='clean'):
        return deepcopy(next(r for r in self.rows if r['mode']==mode and
                             r['change']=='before' and not r['case'][2]))

    def test_one_missing(self):
        row = self.sample('missing')
        q,_,v = dest.verify(row)
        self.assertEqual(v.own,0)
        self.assertEqual(v.conditional,q)
        self.assertEqual(v.strict,0)

    def test_disagree_or_common_error(self):
        _,_,v = dest.verify(self.sample('own_false'))
        self.assertEqual((v.consistent,v.strict,v.conditional),(0,0,0))
        q,_,v = dest.verify(self.sample('both_false'))
        self.assertEqual((v.strict,v.conditional),(3-q,3-q))

    def test_future(self):
        row = self.sample('late')
        row['late'][0][-1]=row['cut']-1
        with self.assertRaises(ValueError):
            dest.verify(row)

    def test_false_seat(self):
        row = self.sample()
        row['seats'][0][0]=3-row['seats'][0][0]
        with self.assertRaises(ValueError):
            dest.verify(row)

    def test_corrupt_apply(self):
        row = self.sample()
        row['journal'][0][2]+=1
        with self.assertRaises(ValueError):
            dest.verify(row)

    def test_deadline_tie(self):
        row = self.sample()
        row['end']=row['used']
        self.assertFalse(dest.verify(row)[1])
