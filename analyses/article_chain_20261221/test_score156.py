"""Small transparent first-cut and aggregate controls. No GUIDE records required."""
import csv
from io import StringIO
from unittest import TestCase

import capture156 as cap
from score156 import confusion
from crosscheck156 import groups, summarize


def read(*rows):
    f = StringIO()
    w = csv.writer(f)
    w.writerow(['OrgId','IncidentId','Timestamp','IncidentGrade',*cap.FIELDS,*cap.old.FIELDS.values()])
    for org,t,y,kind,entity in rows:
        w.writerow([org,1,f'2020-05-01T10:00:0{t}Z',y,'x','y','z','',kind,'r',
                    entity,'','',''])
    f.seek(0)
    return cap.read(f)


class FirstCut(TestCase):
    def test_out_of_order_ties_and_isolation(self):
        rows = [(0,2,cap.TP,'User','3'),(0,0,cap.TP,'User','2'),
                (0,0,cap.TP,'User','1'),(4,0,cap.BP,'User','2')]
        a = read(*rows)
        self.assertEqual(a,read(*reversed(rows)))
        items,labels,excluded,n = a
        self.assertEqual((labels,excluded,n),({(0,1):cap.TP,(4,1):cap.BP},set(),4))
        self.assertEqual(cap.mult.views(items[0,1])[0].counts,(2,))
        self.assertEqual(cap.mult.views(items[4,1])[0].counts,(1,))

    def test_filter_uses_reference_organizations_only(self):
        def row(org):
            return org,0,cap.TP,'File','filler'
        self.assertEqual(read(row(0),row(3),row(4))[2],set())
        self.assertEqual(read(row(0),row(2))[2],{('User','filler')})

    def test_inconsistent_grade_raises(self):
        with self.assertRaisesRegex(ValueError,'contradictory grades'):
            read((0,1,cap.TP,'User','1'),(0,2,cap.BP,'User','1'))

    def test_held_label_is_not_an_example(self):
        with self.assertRaisesRegex(ValueError,'out-of-group label'):
            cap.forecast({},{(4,1):1})

    def test_ceiling_and_pairs(self):
        data = {(1,i):int(i<10) for i in range(20)}
        result = confusion(data,dict.fromkeys(data,'same'))
        self.assertEqual(result['local']['pairs'],10)
        self.assertEqual(result['global_tp']['upper'],0)
        self.assertEqual(result['global_bp']['upper'],0)
        result = confusion(data,data)
        self.assertEqual(result['local']['pairs'],0)
        self.assertEqual(result['global_tp']['upper'],10)

    def test_independent_recount_on_toy_cases(self):
        def row(y):
            return (0,y,{(1,'User','a'),(1,'User','b' if y else 'a')})
        cases = {(0,i):row(i%2) for i in range(40)}
        cases.update({(4,i):row(i) for i in (0,1)})
        pooled,reference,held = groups(cases,set())
        out = summarize(held['test'],pooled,reference)
        self.assertEqual(out['plain']['pairs'],1)
        self.assertEqual(out['typed']['pairs'],0)
        self.assertEqual(out['typed']['correct_half'],2)
        self.assertEqual(out['typed']['decisions'],{'bp':[1,0,0],'tp':[1,0,0]})
