import unittest

from score91 import age_groups, compare_routine, outcome, timely


def record():
    return dict(cuts=[500000000]*5, arrivals=[500000001]*5,stops=[600000000]*5,
                labels=[4]*5,calls=[4,6,6,6,0], original=[0,6,6,6,6])


class TestPairedTransitions(unittest.TestCase):
    def test_false_routine_migration(self):
        r = record()
        self.assertEqual(compare_routine([r]),dict(old={'timely':1},new={'unknown':1}))
        for label,name in [(0,'false_routine'),(6,'unknown'),(3,'other_wrong')]:
            self.assertEqual(outcome(4,label,True),name)

    def test_end_exclusive_and_deadline_inclusive(self):
        r = record()
        r['arrivals'][0] = r['stops'][0]
        self.assertEqual(compare_routine([r])['old'],{'late':1})
        r['stops'][0] = 900000000
        r['arrivals'][0] = 750000000
        self.assertTrue(timely(r,0))
        r['arrivals'][0] += 1
        self.assertFalse(timely(r,0))

    def test_age_group_strict_cut_and_previous(self):
        item = dict(cuts=[500000000]*480,arrivals=[500000001]*480,stops=[600000000]*480,
                    labels=[4]*480,calls=[3]*480,leaders=[3]*480,
                    segments=[(0,3,300000000),(300000000,4,600000000)],
                    received=[330000000,500000000],occurred=[290000000,490000000])
        v = age_groups([item])
        self.assertEqual(v['q4_first200_unseen'],dict(previous=120,n=120,other_wrong=120))
        item['received'][1]-=1
        self.assertEqual(age_groups([item])['q4_first200_seen']['n'],120)


if __name__=='__main__':
    unittest.main()
