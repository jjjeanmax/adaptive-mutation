import unittest

import partial140 as b
import score140b as s


class StatusReplay(unittest.TestCase):
    def test_no_current_status(self):
        model = b.p.models()
        seq = [('GET',0,200)]*12+[('POST',1,200)]
        other = seq[:-1]+[('POST',1,999)]
        for mode in b.e.MODES:
            a = list(b.replay(model,b.public(seq,mode)))
            self.assertEqual(a,list(b.replay(model,b.public(other,mode))))
        self.assertEqual(a[-1][1:],(63,'missing'))

    def test_trace_and_bounds(self):
        data = s.tape()
        self.assertEqual(len(data),684)
        for key,pred in data.items():
            ref = pred['clean']
            for mode,samples in pred.items():
                self.assertEqual(len(samples),len(ref))
                for (u,g,r),(old,_,_) in zip(samples,ref):
                    self.assertEqual(u & old,old)
                    self.assertEqual(g, u if r=='observed' else 63)
                    if mode=='empty':
                        self.assertEqual(g,63)

    def test_all_eligible(self):
        x = b.read('result140b')
        self.assertEqual(x['trace'],s.PIN)
        for k,r in x['coverage'].items():
            self.assertEqual(r.get('observed',0)+r.get('first',0)+r.get('missing',0),r['n'])
            for col in s.METHODS:
                a = x['results'][k+'/all/'+col]
                self.assertEqual(a['n'],r['n'])
                self.assertEqual(a['right']+a['ambiguous']+a['wrong_single'],a['n'])
                self.assertGreaterEqual(a['excluded'],a['wrong_single'])
        for mode in b.ARCHIVE:
            for field in ('n','right','excluded','ambiguous'):
                for col in s.METHODS:
                    subtotal = sum(x['results'][f'r08b/{mode}/q{i}/{col}'][field] for i in range(6))
                    self.assertEqual(subtotal,x['results'][f'r08b/{mode}/all/{col}'][field])
