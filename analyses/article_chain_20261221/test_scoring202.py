import unittest

import score202 as s


class Audit202(unittest.TestCase):
    def test_strict_boundary(self):
        ctrl = [0,1,2,3,4,50,51]
        for now in (49,50,51):
            t = [0,10,12,now,60,65,66]
            v = s.clocks(t,ctrl)
            self.assertEqual(v['strict'], int(now < 50))
            self.assertEqual(v['ceiling'], 1)
        self.assertEqual(s.clocks([0,50,55,60,61,62,63],ctrl)['ceiling'],0)

    def test_use_and_time_limit(self):
        t = s.LIMIT
        control = [1,2,3,4,5,t+120,t+130]
        self.assertEqual(s.clocks([0,t,t,t+1,t+2,t+3,t+4],control)['ceiling'],0)
        self.assertEqual(s.clocks([0,1,2,3,3,3,4],control)['strict'],0)

    def test_timing_separation(self):
        data = s.c.read('live201c')
        totals = s.c.read('score202')['timing201c']
        ok = early = late = budget = 0
        for arms in data['groups']:
            for a,b in zip(dict(arms)[0],dict(arms)[1],strict=True):
                x = a[2][0]
                y = b[2][0]
                cutoff = y[0]+min(x[5]-x[0],250_000_000)
                late += y[1]-y[0]>=250_000_000
                budget += y[1]>=cutoff
                ok += y[3]<min(cutoff,y[5])
                early += y[3]<min(y[5],y[1]+250_000_000,y[1]+x[5]-x[1])
        self.assertEqual((ok,early,late,budget),(71,84,64,125))
        self.assertEqual(totals['all']['ceiling'],256-budget)
        self.assertEqual(s.timing(),totals)

    def test_read_only_baseline_and_versions(self):
        doc = s.c.read('sealed202')
        data = doc['ordinary']
        self.assertEqual(data['original'],data['post_new'])
        self.assertEqual(data['original'],data['error_new'])
        results = s.c.read('score202')
        self.assertEqual(s.ordinary(data),results['ordinary'])
        for trial,seq in data.items():
            for j,name in enumerate(s.NAMES):
                q1 = sum(mask==2 and not code&(1<<j) for run in seq for mask,code in run)
                self.assertEqual(q1,results['ordinary'][trial+'/'+name]['q1'])

    def test_no_new_exclusion(self):
        report = s.c.read('score202')
        cells = report['archives']
        for k,cell in cells.items():
            before = cells[k.rsplit('/',1)[0]+'/base']
            for q in range(6):
                label = 'q'+str(q)
                self.assertLessEqual(cell[label]['max_excluded'],before[label]['max_excluded'])
                if q>=2:
                    # A mistaken singleton {q1} can become {q0,q1} without
                    # restoring the true q2..q5. Keep counting the exclusion.
                    self.assertLessEqual(cell[label]['wrong'],before[label]['wrong'])
                    for metric in ('worst','correct','excluded','max_excluded','n'):
                        self.assertEqual(cell[label][metric],before[label][metric])
            self.assertEqual(cell['q1_deficit'],max(0,(4*cell['q1']['n']+4)//5-cell['q1']['correct']))
        self.assertFalse(any(c['before_external'] for c in report['conditions'].values()))
