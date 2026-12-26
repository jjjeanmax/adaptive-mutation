"""Cross-check receipt accounting, strict timing and paired improvement."""
import unittest
from random import Random
from collections import Counter

import score179t as s
import score179u as other


class Receipt(unittest.TestCase):
    def test_bad_order_or_mask_fails(self):
        order = list(s.ARMS)
        Random(s.SEED).shuffle(order)
        raw = [[None,200,None,100,200,1700,1800,None],
               [[300,None,None,None,None,1200,1300,1400,1500,1600,0,0]]]
        meta = [300,200,500,100,200,1700,1800,400]
        event = [300,500,600,700,1100,1200,1300,1400,1500,1600,63|4<<6|8<<12,1]
        args = ([raw,[meta,[event]],[meta,[event]],raw],[200,200],[(63,4,8)])
        self.assertEqual(len(s.decode(order,*args, Random(s.SEED))[2]),2)
        with self.assertRaises(ValueError):
            s.decode(order[::-1],*args,Random(s.SEED))
        event[10] ^= 12 << 6
        with self.assertRaises(ValueError):
            s.decode(order,*args,Random(s.SEED))

    def test_strict_entry_and_uses(self):
        for t in (100,200,300,400,500):
            row = [0,100,t,500,600,700,800,900,1000,1100,2,1]
            hits, counts = s.readings(row,1,300,500,2)
            self.assertEqual(hits[1], 100 < t < 300)
            self.assertEqual(hits[2], 100 < t < 500)
            self.assertEqual(hits[3], 100 < t < 300)
            self.assertEqual(counts['delivered'], hits[1])
            _, errors = s.readings(row,0,300,500,2)
            self.assertEqual(errors['timely_exclusions'], hits[1])

    def test_stored(self):
        expected = s.c.read('score179')
        for stem, timing, pin in (('score179t', 'times179', s.TIME),
                                   ('score179u', 'times179u', other.TIME)):
            result = s.c.read(stem)
            self.assertIsNone(result['corporate_validation'])
            self.assertEqual(result['n'], 12*2*6088)
            self.assertEqual(result['time'], pin)
            self.assertEqual(s.digest(s.HERE/(timing+'.json')), pin)
            self.assertEqual(result['quality'], s.digest(s.HERE/'score179.json'))
            for tag, flag in result['criteria'].items():
                mode,size,name = tag.split('/')
                signed, pair, harm = [0]*6, 0, Counter()
                for sign, method in zip((-1,1), ('original','fast')):
                    key = f'{tag}/{method}'
                    all_rows = result['scores'][key+'/all']
                    window = result['windows'][f'{mode}/{size}/{method}']
                    self.assertEqual(sum(window[v] for v in
                        ('closed','one_step','sampling','absent','delivered')),6088)
                    self.assertEqual(all_rows['delivered'],window['delivered'])
                    self.assertEqual(result['gaps'][f'{mode}/{size}/{method}']['n'],5108)
                    self.assertEqual(result['ns'][f'{mode}/{size}/{method}/cycle']['n'],5120)
                    sums = Counter()
                    ok = []
                    for q in range(6):
                        row = result['scores'][key+f'/q{q}']
                        sums.update(row)
                        prior = expected['scores'][f'r08b/{mode}/{name}'][f'q{q}']
                        self.assertEqual(row['issue_right'],prior['right'])
                        self.assertEqual(row['issue_excluded'],prior['excluded'])
                        self.assertLessEqual(row['primary'],row['issue_right'])
                        self.assertLessEqual(row['both_u100'],row['both'])
                        self.assertLessEqual(row['both'],row['primary'])
                        signed[q] += sign*row['primary']
                        ok.append(5*row['primary']>=4*row['n'] and 20*row['issue_excluded']<=row['n'])
                    self.assertEqual(sums, all_rows)
                    self.assertEqual(ok, flag['thresholds'][int(sign==1)])
                    self.assertEqual(sum(result['per_run'][key+'/'+str(i)]['primary']
                                         for i in range(12)), all_rows['primary'])
                    joint = result['joint'][key+'/all']
                    self.assertEqual(joint['n'],328)
                    self.assertEqual(joint['primary'], sum(result['joint'][key+f'/q{q}']['primary']
                                                            for q in (1,2,3,5)))
                    pair += sign*joint['primary']
                    for metric in ('timely_exclusions','timely_false_quiet'):
                        harm[metric] += sign*all_rows[metric]
                    if name != 'repeat':
                        control = result['scores'][f'{mode}/{size}/repeat/{method}/all']
                        delta = result['changes'][key]
                        self.assertEqual(delta['loss'],0)
                        self.assertEqual(all_rows['primary']-control['primary'], delta['gain'])
                self.assertEqual(flag['delta'],signed)
                self.assertEqual(flag['pair'],pair)
                self.assertEqual(harm,flag['harm'])
                self.assertEqual(flag['relative'],min(signed)>0 and pair>0 and max(harm.values())<=0)


if __name__ == '__main__':
    unittest.main()
