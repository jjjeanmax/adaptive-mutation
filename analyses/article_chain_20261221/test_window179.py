"""Check both label conventions without substituting one for the other."""
from collections import Counter
import unittest

import window179 as w


class Window179(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = w.c.read('window179')
        cls.clock = w.c.read('score179u')
        cls.cells = cls.doc['results']

    def test_denominators(self):
        self.assertEqual(self.doc['score'], w.digest(w.HERE/'score179u.json'))
        self.assertEqual(self.doc['time'], self.clock['time'])
        self.assertIsNone(self.doc['corporate_validation'])
        transitions = self.doc['ordered_transitions']
        self.assertEqual(sum(transitions[f'q{q}'] for q in range(6)),108)
        self.assertEqual(sum(transitions[f'q{q}_empty'] for q in range(6)),18)
        for tag, row in self.cells.items():
            if not tag.endswith('/all'):
                continue
            prefix = tag[:-3]
            self.assertEqual(row['n'],6088)
            for groups in (('first','later','other'),tuple(f'q{j}' for j in range(6))):
                total = Counter()
                for k in groups:
                    total.update(self.cells[prefix+k])
                self.assertEqual(total,row)
            if '/ordering/' in tag:
                self.assertEqual(self.cells[prefix+'first']['n'],90)
            self.assertEqual(row['possible'],self.cells[tag.replace('/ordering/', '/primary/')]['possible'])
            self.assertLessEqual(row['on_time'],row['correct_in_window'])
            self.assertLessEqual(row['correct_in_window'],row['possible'])

    def test_additional_decisions_only_once(self):
        for tag, extra in self.doc['changes'].items():
            self.assertEqual(extra['n'],extra['correct']+extra['excluded'])
            self.assertEqual(extra['n'],sum(extra.get(k, 0) for k in
                ('closed','one_step','sampling','absent','delivered')))
            if not tag.endswith('/primary'):
                continue
            mode, size, method, _ = tag.split('/')
            before, after = [self.clock['scores'][f'{mode}/{size}/{name}/{method}/all']
                             for name in ('repeat','last')]
            self.assertEqual(extra['n'],after['issue_right']-before['issue_right'])
            self.assertEqual(extra.get('delivered', 0),after['primary']-before['primary'])

    def test_window_limit_is_conditional_on_measured_stamps(self):
        for mode, counts in (('single',(3921,3547,2148)), ('bursts',(3889,3500,2171))):
            tag = f'{mode}/256/fast/primary/'
            self.assertEqual(tuple(self.cells[tag+'all'][k] for k in
                             ('possible','correct_in_window','on_time')),counts)
            for q in range(6):
                cell = self.cells[tag+f'q{q}']
                self.assertLess(5*cell['possible'],4*cell['n'])


if __name__ == '__main__':
    unittest.main()
