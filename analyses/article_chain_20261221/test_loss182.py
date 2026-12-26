"""Cross-artifact checks on the two paths and the receipt dropout sweep."""
import unittest
import loss182 as trial
import score182 as s


class Deletion(unittest.TestCase):
    def test_complements(self):
        for g in range(60):
            self.assertNotEqual(trial.keep('even',g),trial.keep('odd',g))
            self.assertEqual(sum(trial.keep(k,g) for k in trial.PATTERNS[4:]),9)
            self.assertTrue(trial.keep('all',g))
            self.assertFalse(trial.keep('none',g))

    def test_invalid_mode(self):
        with self.assertRaises(ValueError):
            trial.keep('skip10',0)

    @classmethod
    def setUpClass(cls):
        cls.shift,cls.data,cls.loss = (s.c.read(k) for k in ('shift182','score182','loss182'))

    def test_observed_extremes(self):
        self.assertEqual(self.data['time'],self.loss['source'])
        self.assertEqual(self.data['time'],s.TIME)
        for mode in ('single','bursts'):
            for state,arm,source in (('all','restored','restored'),('none','partial','current')):
                key = mode+'/'+state
                for q in range(6):
                    label = f'/q{q}'
                    before = self.loss['counts'][key+label]
                    live = self.data['scores'][mode+'/256/'+arm+label]
                    prior = self.shift['by_case']['r08b/'+mode+'/'+source]['q'+str(q)]
                    self.assertEqual(before['primary'],live['issue_right'])
                    self.assertEqual(before['primary'],prior['correct'])
                    self.assertEqual(before['issue_excluded'],live['issue_excluded'])
                    self.assertEqual(before['issue_excluded'],prior['excluded'])
                    self.assertLessEqual(live['primary'],live['issue_right'])
                    self.assertLessEqual(live['timely_exclusions'],live['issue_excluded'])
                self.assertEqual(self.loss['counts'][key+'/all']['joint'],
                                 self.shift['by_case']['r08b/'+mode+'/'+source]['pairs']['correct'])

    def test_positions(self):
        for mode in ('single','bursts'):
            for v in trial.PATTERNS:
                key = mode+'/'+v
                cells = [self.loss['counts'][key+f'/q{q}'] for q in range(6)]
                flags = [5*x['primary']>=4*x['n'] and 20*x['issue_excluded']<=x['n'] for x in cells]
                self.assertEqual(flags,self.loss['absolute_before_delivery'][key])
                total = self.loss['counts'][key+'/all']
                for k in ('n','primary','issue_excluded','false_quiet','new_vs_none','new_vs_all'):
                    self.assertEqual(total[k],sum(x[k] for x in cells))

    def test_quality_hashes(self):
        for mode in ('single','bursts'):
            for i in range(12):
                self.assertEqual(self.shift['restored_hashes'][f'r08b/{mode}/{i}'],
                                 self.loss['hashes'][f'{mode}/all/{i}'])

    def test_issued_and_received(self):
        for mode in ('single','bursts','clean'):
            for n in ('256','1'):
                tag = mode+'/'+n+'/'
                for method in ('base','partial','restored','early'):
                    k = tag+method
                    w = self.data['windows'][k]
                    a = self.data['scores'][k+'/all']
                    self.assertEqual(sum(w[t] for t in ('closed','one_step','sampling','absent','delivered')),6088)
                    self.assertEqual(a['delivered'],w['delivered'])
                    self.assertGreaterEqual(a['delivered'],a['primary']+a['timely_exclusions'])
                    self.assertEqual(a['primary'],sum(self.data['per_run'][k+'/'+str(i)]['primary']
                                                      for i in range(12)))
                current = self.data['scores'][tag+'restored/all']
                other = self.data['scores'][tag+'early/all']
                for name in ('issue_excluded','issue_false_quiet','issue_right'):
                    self.assertEqual(current[name],other[name])
