"""Synthetic task ordering, expiry and true-state exclusion checks."""
import unittest
import score272c as s


def case(mask=1,ended=0,use=11,done=12,read=16,ready=15,arrival=3,progress=4,issue=5):
    body = (1,arrival,progress,ready,issue,issue+2,8,9,10,use,done,read,20,mask,
            63 if ended else mask,ended)
    s.trial.validate(body)
    return (14,14,14,14,*body)


def outcome(row,q=0,limit=13):
    base = [0]*23
    base[5],base[7],base[8],base[12],base[14] = 4,15,5,9,12
    base[-2:]=1,1
    return s.evaluate(row,base,limit,q)


class BoundTests(unittest.TestCase):
    def test_on_time(self):
        c=outcome(case())
        self.assertEqual((c['active'],c['strict'],c['shared_now']),(1,1,1))

    def test_prior_deadline_tie(self):
        c=outcome(case(),limit=12)
        self.assertEqual((c['active'],c['on_time'],c['strict']),(1,1,0))

    def test_task_completion_tie(self):
        c=outcome(case(ready=12))
        self.assertEqual((c['correct'],c['active'],c['strict'],c['write_race']),(1,0,0,1))

    def test_early_signal_waits_for_progress(self):
        c=outcome(case(issue=2))
        self.assertEqual((c['issued_before_progress'],c['strict']),(1,1))

    def test_late_write_still_counts_error(self):
        c=outcome(case(mask=2,ready=10))
        self.assertEqual((c['excluded'],c['accepted_excluded'],c['active_excluded']),(1,1,0))
        self.assertEqual(c['write_race'],1)

    def test_closed_before_write(self):
        c=outcome(case(mask=2,ended=1,ready=9,read=10))
        self.assertEqual((c['excluded'],c['accepted_excluded'],c['active_excluded']),(1,0,0))
        self.assertEqual((c['already_closed'],c['write_race']),(1,0))

    def test_invalid_witness(self):
        with self.assertRaises(ValueError):
            case(ended=1,ready=9,read=14)
        with self.assertRaises(ValueError):
            case(progress=9)

    def test_group_cut(self):
        group=outcome(case(mask=2))
        for _ in range(18):
            group.update(outcome(case()))
        self.assertFalse(s.passes(group,'strict'))
        group.update(outcome(case()))
        self.assertTrue(s.passes(group,'strict'))
