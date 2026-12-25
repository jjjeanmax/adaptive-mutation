import unittest
from collections import Counter
import scored144 as s


class Transitions(unittest.TestCase):
    def test_exact_conservation(self):
        data = s.read('scored144')
        check = s.read('handover144')
        self.assertEqual(s.digest(s.HERE/'times144.json'),s.PIN)
        self.assertEqual(s.read('times144')['pins'],s.trial.pins())
        self.assertEqual(data['counts']['parity'],48704)
        self.assertEqual(data['counts']['repeat_equal'],24352)
        for size in (1,256):
            for mode in s.trial.MODES:
                tag = f'{size}/{mode}/'
                for f in s.FIELDS:
                    k = tag+f+'/'
                    cell = data['groups'][k+'all']
                    self.assertEqual(cell['n'],6088)
                    self.assertEqual(data['pairs'][k+'all']['n'],328)
                    self.assertEqual(data['transitions'][k+'all']['changes'],108)
                    for key in ('n','right','excluded','timely','ambiguous'):
                        self.assertEqual(sum(data['groups'][k+f'q{q}'][key] for q in range(6)),
                                         cell[key])
                        self.assertEqual(sum(data['byrun'][k+str(j)][key] for j in range(12)),
                                         cell[key])
                    self.assertLessEqual(cell['timely'],cell['right'])
                self.assertEqual(data['transitions'][tag+'old/all'],check['archive'][mode+'/all'])
                base = data['groups'][tag+'checked/all']
                diff = data['changes'][tag+'all']
                cond = data['groups'][tag+'conditional/all']
                self.assertEqual(base['right']+diff['correct'],cond['right'])
                self.assertEqual(base['excluded']+diff['conditional_new_exclusion'],cond['excluded'])
                self.assertEqual(cond['ambiguous']+diff['changed'],base['ambiguous'])
                self.assertEqual(diff['matched_routine_excluded'],diff['changed'])
                self.assertEqual(diff['matched_routine_pair_excluded'],0)

    def test_bad_mask(self):
        for row in ([63,63,33,32,1],[63,63,33,32,False],[63,9,33,32,True],
                    [1,1,1,1,True],[0,63,33,32,True],[63,63,3,2,True]):
            with self.assertRaises(ValueError):
                s.verify(row)

    def test_two_sides(self):
        c = Counter()
        for a,b in ((1,8),(63,8),(1,4),(1,9)):
            s.paired(c,3,a,b)
        self.assertEqual(c,dict(n=4,right=1,excluded=1,ambiguous=2))

    def test_clock_is_not_a_success(self):
        c = s.read('scored144')['transitions']
        old = c['256/clean/old/q5']
        new = c['256/clean/conditional/q5']
        self.assertEqual((old['right_250'],new['right_250']),(0,6))
        self.assertEqual(new['right_250_with_room'],2)
        self.assertEqual(new['tied_exclusion'],6)
