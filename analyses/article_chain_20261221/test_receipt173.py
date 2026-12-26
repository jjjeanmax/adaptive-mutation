"""Regression checks for the retrospective, paired 172 clock analysis."""
from collections import Counter
from pathlib import Path
import unittest

import receipt173 as r


def event(entry=100,sample=400,leave=500,row=900,mask=8,present=1):
    return [0,entry,sample,leave,row,row,row,row,row,row,mask,present]


class Receipt(unittest.TestCase):
    def test_independent_bounds(self):
        # The primary control ties the receipt. The second ties the later stamp.
        flags = r.verdict(event(),3,400,500,0)
        self.assertEqual(flags,(True,False,True,False,True,False,False,False))
        flags = r.verdict(event(leave=900),3,2000,2000,0)
        self.assertEqual(flags,(True,)*4+(False,)*4)
        for row in (event(sample=100),event(row=500,sample=500),
                    event(mask=40),event(mask=63,present=0)):
            self.assertFalse(any(r.verdict(row,3,2000,2000,0)))
        self.assertFalse(any(r.verdict(
            event(sample=r.LIMIT,leave=r.LIMIT,row=r.LIMIT+100),3,r.LIMIT+100,r.LIMIT+100,0)))

    def test_common_and_different_origins(self):
        # 2u on the same invocation, 4u on two elapsed times.
        self.assertFalse(any(r.verdict(event(entry=200),3,2000,2000,100)))
        self.assertFalse(any(r.verdict(event(row=600),3,2000,2000,100)))
        bits = r.verdict(event(),3,800,900,100)
        self.assertEqual(bits,(True,False,True,False,True,False,False,False))
        self.assertEqual(r.verdict(event(),3,1000,1000,100),(True,)*8)
        with self.assertRaises(ValueError):
            r.verdict(event(leave=300),3,1000,1000,100)
        with self.assertRaises(ValueError):
            r.verdict(event(),3,1000,1000,-100)

    def test_pair_requires_same_bound_on_both_sides(self):
        x = r.outcomes(event(),3,500,300)
        y = r.outcomes(event(mask=1),0,300,500)
        pair = Counter()
        r.add(pair,x,y)
        self.assertEqual(pair['n'],1)
        self.assertEqual(pair['live'],1)
        self.assertEqual(pair['lost_at_leave'],0)
        self.assertEqual(pair['primary']+pair['second']+pair['both'],0)

    def test_paired_duration(self):
        x,y = event(),event()
        x[0],x[7],x[9] = 100,500,1200
        y[0],y[7],y[9] = 500,800,2000
        self.assertEqual(r.differences(x,y),(-300,100,-400))
        self.assertEqual(r.differences(y,x),(300,-100,400))
        # Median of paired differences need not equal a difference of medians.
        a,b = [0,500,900],[0,900,500]
        z = r.durations([p-q for p,q in zip(a,b,strict=True)])
        self.assertEqual(z['positive_u100']+z['negative_u100'],0)
        a,b = [0,500,900],[500,900,0]
        self.assertEqual(r.durations([p-q for p,q in zip(a,b,strict=True)])['middle'],[-400])
        self.assertEqual(r.durations(a)['middle'],r.durations(b)['middle'])

    def test_equal_leave_row_not_expiry(self):
        # Count all singleton candidates, even incorrect ones. If the total
        # equals the number of lost correct receipts, all losses were ties.
        data = r.read('times172')
        causes = Counter()
        for batch in data['batches'].values():
            for _,arms in r.a.c.p.p.unpack(batch):
                for i in r.OBSERVERS:
                    for row in arms[i][1]:
                        if row[11] and row[10].bit_count()==1:
                            limit = min(row[4],row[7],r.LIMIT)
                            if row[1]<row[2]<limit<=row[3]:
                                causes['tie' if row[3]==row[4]<r.LIMIT else 'other'] += 1
        self.assertEqual(causes,Counter(tie=5))
        total = sum(v['lost_at_leave'] for k,v in r.read('receipt173')['scores'].items()
                    if k.endswith('/all'))
        self.assertEqual(total,causes['tie'])

    def test_pinned_observations(self):
        data = r.read('receipt173')
        self.assertEqual(data['pins']['script'],r.digest(Path(r.__file__)))
        self.assertEqual(data['pins']['history'],r.c.model.b.m.PUBLIC_SHA)
        self.assertEqual(data['pins']['time'],r.digest(r.HERE/'times172.json'))
        self.assertEqual(data['pins']['score'],r.digest(r.HERE/'score172.json'))
        self.assertEqual(data['pins']['forecasts'],r.digest(r.HERE/'sealed171.json'))
        r.reconcile(data['scores'],data['pairs'],r.read('score172'))
        for m in r.OBSERVERS:
            prefix = 'single/256/'+r.NAMES[m]+'/'
            self.assertEqual(data['scores'][prefix+'all']['live'],(3648,3855,3877)[m-1])
            self.assertEqual(data['pairs'][prefix+'all']['live'],(114,116,121)[m-1])
            self.assertEqual(data['pairs'][prefix+'all']['live_u100'],(1,0,2)[m-1])
        for table in ('scores','pairs'):
            d = data[table]
            for key,cell in d.items():
                if key.endswith('/all'):
                    self.assertEqual(cell['n'],6088 if table=='scores' else 328)
                    parts = [d[key[:-3]+f'q{i}'] for i in range(6) if key[:-3]+f'q{i}' in d]
                    for field,value in cell.items():
                        self.assertEqual(sum(p[field] for p in parts),value)
        for key,row in data['delta_ns'].items():
            if '/all/' in key:
                n = sum(data['delta_ns'][key.replace('/all/',part)]['n']
                        for part in ('/earlier/','/later/'))
                self.assertEqual(n,row['n'])
                self.assertEqual(n,5120 if key.endswith('/cycle') else 6088)
            self.assertEqual(row['n'],row['negative']+row['equal']+row['positive'])


if __name__=='__main__':
    unittest.main()
