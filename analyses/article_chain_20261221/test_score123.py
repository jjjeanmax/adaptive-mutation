from collections import Counter
import unittest
import score123 as r


def group():
    phase=[Counter(correct=81,wrong=9,uncertain=10) for _ in range(6)]
    return dict(phase=phase,cells=[['normal',i,0,v] for i,v in enumerate(phase)])


def withdraw(x,k,name,n):
    x['phase'][k][name]-=n
    x['phase'][k]['uncertain']+=n


class PhaseChecks(unittest.TestCase):
    def test_exact_threshold(self):
        x=group()
        withdraw(x,1,'correct',1)
        withdraw(x,2,'wrong',2)
        withdraw(x,5,'wrong',1)
        c=r.comparison(group(),x)
        self.assertTrue(c['local_pass'])
        self.assertEqual(c['loss_and_avoided'][2],[0,2])
        withdraw(x,4,'correct',2)
        c=r.comparison(group(),x)
        self.assertFalse(c['local_pass'])
        self.assertEqual(c['below'],[['normal',4,0,100,81,79]])

    def test_both_required(self):
        x=group()
        withdraw(x,2,'wrong',2)
        self.assertFalse(r.comparison(group(),x)['local_pass'])

    def test_other_class_withdrawn(self):
        x=group()
        withdraw(x,3,'correct',1)
        with self.assertRaises(ValueError):
            r.comparison(group(),x)

    def test_clock_changed(self):
        x=group()
        x['phase'][2]['absent']+=1
        with self.assertRaises(ValueError):
            r.comparison(group(),x)

    def test_queue_time(self):
        base={k:[(0,0,0,0,1),(0,0,0,0,1)] for k in r.CONTROL}
        codes=[[1]*len(r.NAMES)]*2
        data=[({},base,[[1,55_000_000],[1,1_000_000]],None,codes)]
        seq=r.repeated(data,5_000_000)[0][1]
        for rows in seq.values():
            self.assertEqual([x[1] for x in rows],[260_000_000,266_000_000])
