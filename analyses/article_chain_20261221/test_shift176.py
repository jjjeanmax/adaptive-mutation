"""Do not promote a pooled pass to a per-run or per-schedule result."""
import unittest
import runs176 as runs
import shift176 as shift


class Scores(unittest.TestCase):
    def test_exact_limits(self):
        self.assertTrue(runs.passes({'q1':[20,16,1]}))
        for d in ({},{'q1':[0,0,0]},{'q1':[20,16,2]},{'q1':[20,15,0]}):
            self.assertFalse(runs.passes(d))

    def test_only_one_complete_run_per_schedule_and_no_common_one(self):
        data = runs.audit()
        self.assertEqual(data,shift.c.read('runs176'))
        repeat = data['repeat']
        self.assertEqual(len(repeat['both']),6)
        self.assertFalse(repeat['both_full'])
        for name,expected in (('single',85),('bursts',82)):
            x = repeat['modes'][name]
            self.assertTrue(runs.passes(x['pooled']))
            self.assertEqual(len(x['full']),4)
            self.assertEqual(len(set(x['passed'])&set(x['full'])),1)
            self.assertEqual(x['without']['5']['q4'][:2],[107,expected])
            self.assertIn('5',x['sensitive'])

    def test_all_shifts_and_equal_exposure(self):
        for width in (1,5):
            for size in (1,5,50,73):
                positions = [shift.hidden(size,width,i) for i in range(10*width)]
                self.assertEqual([sum(j in p for p in positions) for j in range(size)],[width]*size)

    def test_trace_pins_and_every_denominator(self):
        d = shift.c.read('shift176')
        self.assertEqual(d['seal'],shift.digest(shift.HERE/'shifts176.json'))
        self.assertEqual(shift.c.read('shifts176')['pins'],shift.pins())
        self.assertIsNone(d['receipt_times'])
        self.assertIsNone(d['corporate_validation'])
        self.assertEqual(len(d['checks']),240)
        for key,row in d['scores'].items():
            self.assertEqual(row['all']['total'],6088)
            self.assertEqual(d['pairs'][key]['all']['n'],328)
            phase = d['checks'][key]['phase']
            for q,v in phase.items():
                x = row[q]
                self.assertEqual(v,runs.passes({q:(x['total'],x['right'],x['excluded'])}))

    def test_loss_positions_with_no_new_exclusion(self):
        d = shift.c.read('shift176')
        for width,expected in ((1,5),(5,11)):
            checks = d['checks']
            keys = [f'{width}/{i}/' for i in range(10*width)]
            self.assertEqual(sum(checks[k+'repeat']['pooled'] for k in keys),expected)
            self.assertFalse(any(checks[k+'repeat']['safe'] for k in keys))
            self.assertTrue(all(checks[k+'resilient']['safe'] for k in keys))
