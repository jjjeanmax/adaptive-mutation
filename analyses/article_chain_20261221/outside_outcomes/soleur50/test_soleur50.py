from pathlib import Path
from runpy import run_path
import unittest


api = run_path(str(Path(__file__).with_name('compare.py')))
compare = api['compare']


class WorkflowControl(unittest.TestCase):
    def setUp(self):
        self.data = api['load']()

    def test_denominators(self):
        out = compare(self.data)
        self.assertEqual(out['unclassified'], [94,95,97,98])
        for stage in ('start','final'):
            self.assertEqual(out['partitions'][stage], [[93,96,97],[94,95,98]])
        a,b = [self.data['runs'][i] for i in (0,3)]
        for field in ('version','title','workflow_name'):
            self.assertNotEqual(a[field],b[field])
        for row in (a,b):
            seq = ''.join(j[-1] for j in row['jobs'])
            self.assertEqual([seq.count(k) for k in '+-'], [26,6])

    def test_reports(self):
        linked = compare(self.data)['linked']
        self.assertEqual(set(linked),{46298906508,48531705344})
        for rid,label,count,after,delay in [
                (46298906508,'reported_approved',13,189,54),
                (48531705344,'reported_unauthorized',1,606,182)]:
            row = linked[rid]
            self.assertEqual((row['report'],row['earlier_comments']), (label,count))
            self.assertEqual((row['start_to_report_s'],row['status_to_report_s']), (after,delay))
            self.assertTrue(row['same_account'])
            self.assertFalse(row['available_before_start'] or row['available_before_update'])

    def test_cutoff_is_strict(self):
        report = self.data['reports'][0]
        report['recorded'] = self.data['runs'][0]['created_at']
        out = compare(self.data)['linked'][report['run']]
        self.assertFalse(out['available_before_start'])
        self.assertTrue(out['available_before_update'])
        report['before'][0][1] = report['recorded']
        with self.assertRaises(ValueError):
            compare(self.data)

    def test_future_cannot_change_start(self):
        before = compare(self.data)['partitions']
        self.data['runs'][0]['jobs'][0][-1] = '+'*20
        after = compare(self.data)['partitions']
        self.assertEqual(before['start'],after['start'])
        self.assertNotEqual(before['final'],after['final'])

    def test_no_foreign_id_or_missing_task(self):
        self.data['reports'][0]['run'] = 9999
        with self.assertRaises(ValueError):
            compare(self.data)
        self.data['runs'].pop()
        with self.assertRaises(ValueError):
            compare(self.data)
