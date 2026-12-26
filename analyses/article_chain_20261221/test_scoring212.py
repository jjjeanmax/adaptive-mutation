import unittest
from copy import deepcopy
import score212 as s


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.records()
        cls.jobs = s.l.design()

    def test_receipts_and_results(self):
        for job,record in zip(self.jobs,self.data,strict=True):
            self.assertEqual(len(s.audit(job,record)),1+job[1])

    def test_reject_relabelled_splits_or_commits(self):
        for (n,d,r,k),record in zip(self.jobs,self.data,strict=True):
            with self.assertRaises(ValueError):
                s.audit((n,not d,r,k),record)
            with self.assertRaises(ValueError):
                s.audit((n,d,not r,k),record)

    def test_corrupted_observations(self):
        for column in range(4):
            record = deepcopy(self.data[0])
            if column==0:
                record[0][0][0][1] = record[0][0][1][0]
            elif column==1:
                record[1][0][1] += 1
            elif column==2:
                record[2][0][1] = 0
            else:
                record[3][0][-1][-1] += 1
            with self.assertRaises(ValueError):
                s.audit(self.jobs[0],record)

    def test_replay_checks_frozen_masks(self):
        record = deepcopy(self.data[0])
        record[0][-1][3][0] = 63
        with self.assertRaises(ValueError):
            s.replay(0,self.jobs[0],record,s.p.build(),s.u.develop())

    def test_summary_from_raw(self):
        actual = s.grade()
        self.assertEqual(actual,s.p.c.read('score212'))
        self.assertIsNone(actual['incident_accuracy'])
        for key,rows in actual['groups'].items():
            for method,row in rows.items():
                if method=='boundary':
                    continue
                self.assertEqual(row['n'],row['excluded']+row['uncertain'])
                self.assertEqual(row['unique_q0'],0)
                hit = (key.startswith('split') and method=='observed') or method=='false_start'
                self.assertEqual(row['q0_q4'],288 if hit else 0)
