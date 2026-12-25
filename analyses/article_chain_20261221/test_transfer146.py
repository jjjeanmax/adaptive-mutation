import unittest
from scored146 import read, LIMITS


class Transfer(unittest.TestCase):
    def test_denominators(self):
        rows = read('transfer146')
        self.assertEqual(LIMITS,rows['limits'])
        for part,n in [('test',24355),('r06',168686)]:
            for scale in ('baseline','recorded','half','double'):
                prefix = f'{part}/{scale}/'
                total = rows['counts'][prefix+'all']
                self.assertEqual(total['n'],n)
                for label in ('n','right','saved','lost','excluded','ambiguous'):
                    self.assertEqual(total[label],sum(rows['counts'][prefix+f'q{j}'][label] for j in range(6)))
                self.assertEqual(total['right']+total['lost'],rows['counts'][part+'/baseline/all']['right'])
                self.assertEqual(total['excluded']+total['saved'],rows['counts'][part+'/baseline/all']['excluded'])

    def test_clocks(self):
        c = read('transfer146')['dates']
        self.assertEqual(c['dates']-c['records'],c['pairs'])
        self.assertEqual(c['equal']+c['increased']+c['decreased'],c['pairs'])
        self.assertEqual(c['equal'],2030)
