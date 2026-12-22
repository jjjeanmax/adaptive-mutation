from copy import deepcopy
from collections import Counter
import unittest

from audit import AGE, INDEX, archive, collect, counts, inspect, shortcut, validate


class Check(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data,*cls.tables = archive('observed')

    def test_nodes(self):
        for node in INDEX:
            local = node=='observed'
            rows = collect(node)
            self.assertEqual(counts(rows),(2400,1000,596,804) if local else (2400,1000,600,800))
            self.assertEqual(counts(rows,'open'),(2400,0,0,2400))
            self.assertEqual(shortcut(rows),(225,247) if local else (254,237))
            self.assertEqual(sum(r['elapsed']>=AGE for r in rows),4 if local else 0)
            for mode in ('basic','delegate'):
                self.assertEqual(counts([r for r in rows if r['mode']==mode]),(400,400,0,0))
            changed = [r for r in rows if r['previous'] and r['truth']!=r['previous']['truth']]
            self.assertEqual(len(changed),840)
            self.assertEqual(sum(all(x['answers']['mandate']==[x['truth']] for x in (r['previous'],r))
                                 for r in changed),280)
            pairs = Counter((r['previous']['op'],r['op'],r['previous']['truth']=='q0',r['truth']=='q0')
                            for r in rows if r['previous'])
            self.assertEqual(len(pairs),100)
            self.assertEqual(set(pairs.values()),{12})

    def test_shortcut_rigging(self):
        plan = deepcopy([s for s,*_ in self.data])
        for a,b,mode in plan:
            if a[2:4]==[0,0]:
                a[1]=a[0]
        with self.assertRaisesRegex(ValueError,'transition balance'):
            validate(plan)

    def alteration(self,edit):
        data = deepcopy(next(s for s in self.data if s[0][2]=='basic'))
        edit(data[1][0]['rows'][0],data[2][0][0],data[3][0][0])
        with self.assertRaises(ValueError):
            list(inspect(*data,*self.tables,set()))

    def test_rebound_receipt(self):
        self.alteration(lambda r,j,a:a['key'].__setitem__(6,'other'))

    def test_false_authority(self):
        self.alteration(lambda r,j,a:r['order'].update(delegated=True))

    def test_changed_execution(self):
        self.alteration(lambda r,j,a:j.update(driver='other'))

    def test_relabel_after_observation(self):
        self.alteration(lambda r,j,a:j.update(role=1-j['role']))

    def test_clock_rollback(self):
        self.alteration(lambda r,j,a:a.update(applied=a['checked']-1))

    def test_probe_timestamp(self):
        self.alteration(lambda r,j,a:r['report']['samples'][0].__setitem__(3,r['report']['seen']))

    def test_changed_answer(self):
        self.alteration(lambda r,j,a:a['answers'].update(mandate=[]))

    def test_duplicate_run(self):
        seen = set()
        list(inspect(*self.data[0],*self.tables,seen))
        with self.assertRaisesRegex(ValueError,'duplicate'):
            list(inspect(*self.data[0],*self.tables,seen))
