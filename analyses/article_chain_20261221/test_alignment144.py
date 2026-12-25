import unittest

import alignment144 as align
from phase_request_template import Template


class External(unittest.TestCase):
    def test_alignment_is_only_an_addition(self):
        d = align.p.read('alignment144')
        self.assertEqual(d['trace'],align.frozen.PIN)
        for name,value in d['pins'].items():
            file = (align.p.LAB if name.startswith('phase_') else align.HERE)/name
            self.assertEqual(align.digest(file),value)
        tables = d['results']
        for k,r in tables.items():
            if k.endswith('/base'):
                stem = k[:-4]
                revised = tables[stem+'aligned']
                self.assertEqual(r,tables[stem+'wrong'])
                self.assertEqual(r['routine'],revised['routine'])
                self.assertEqual(r['excluded']-revised['excluded'],revised['changed'])
                self.assertEqual(r['active']-revised['active'],revised['would_lose'])
                self.assertLessEqual(revised['excluded'],tables[stem+'legacy']['excluded'])
        self.assertEqual(tables['azure/tenth/all/aligned']['excluded'],21)
        self.assertEqual(tables['azure/tenth/all/aligned']['active'],11)
        self.assertEqual(tables['azure/tenth/all/aligned']['routine'],449)
        self.assertEqual(tables['agent/clean/all/aligned']['changed'],0)

    def test_current_outcome_has_no_effect(self):
        doc = Template('t','v',0,10,(('GET',0,200),('POST',1,200)))
        def replay(code):
            rows = [('GET',0,code),('POST',1,200)]
            return list(align.compare(rows,doc,'t','v','clean',[(8,8,0)]*2))
        left,right = replay(200),replay(404)
        self.assertEqual(left[0],right[0])
        self.assertEqual(left[1],(8,9,9,8))
        self.assertEqual(right[1],(8,8,8,8))

    def test_no_witness_means_no_extra_signal(self):
        d = align.p.read('controls144')
        for mode in ('clean','single','bursts','empty'):
            public = d['results']
            self.assertEqual(public[mode+'/wrong'],public[mode+'/absent'])
            self.assertEqual(public[mode+'/late'],public[mode+'/absent'])
            self.assertEqual(public[mode+'/no_auth']['supported'],0)
            self.assertEqual(public[mode+'/no_flow'].get('q5',0),0)
