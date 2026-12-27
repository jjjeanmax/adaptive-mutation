"""Cross-checks for the two recorded series. No new timing trials."""
import json
import random
import unittest

import live248 as x
import score248 as s
import live248b as b
import score248b as local
import order248
import counter248
import pair248a
import reference248 as ref


class Evidence(unittest.TestCase):
    def test_locked_series(self):
        s.run(False)
        d = json.loads(s.OUT.read_bytes())
        self.assertEqual((d['n'], d['paired_comparisons']), (960,480))
        self.assertEqual(d['pairs']['direct/all']['correct'],384)
        self.assertEqual(d['counts']['open_mode/all']['ambiguous'],960)
        self.assertIsNone(d['corporate'])

    def test_retiming(self):
        local.run(False)
        d = json.loads(local.OUT.read_bytes())
        self.assertIsNone(d['acceptance'])
        self.assertEqual(d['generations']['restore']['generation'],0)
        self.assertEqual(d['generations']['elsewhere']['equality'],334)
        for mode in ('direct','prepared'):
            self.assertEqual(d['pairs'][mode+'/all']['fits_pre_use'],0)

    def test_altered_result(self):
        data = x.read(b.OUT)
        data['rows'][0]['arms']['direct']['output'][1] += 1
        with self.assertRaises(ValueError):
            local.audit(data)

    def test_independent_clock(self):
        clock = order248.audit()
        self.assertEqual(clock,json.loads(order248.OUT.read_bytes()))
        for mode,expected in (('remote',480),('direct',347),('prepared',342)):
            rows = [clock[mode+'/'+n] for n in ('1','4096')]
            self.assertEqual(sum(r['n'] for r in rows),960)
            self.assertEqual(sum(r['timely'] for r in rows),expected)
            self.assertEqual(clock[mode+'/pairs/different']['use_fits'],0)

    def test_contrasts(self):
        d = counter248.audit()
        self.assertEqual(d,json.loads(counter248.OUT.read_bytes()))
        p = d['projections']
        self.assertEqual(p['no_expression']['unambiguous_rows'],192)
        self.assertEqual(p['no_grant']['mixed'],160)
        self.assertEqual(p['no_matrix']['best_singletons'],384)
        self.assertEqual(p['complete']['unambiguous_rows'],960)
        self.assertEqual(d['hypothetical_only']['mixed'],960)
        self.assertIsNone(d['incident_validation'])

    def test_old_pair_bound(self):
        self.assertEqual(pair248a.numerical()['clean_vs_changed_copy']['best_yes'],16)

    def test_independent_minor_check(self):
        rng = random.Random(248)
        for k in range(1000):
            a,c,t = (tuple(rng.randint(1,16) for _ in range(5)) for _ in range(3))
            if k%4==0:
                c = a
            if k%5==0:
                t = a[:4]+(a[4]%16+1,)
            self.assertEqual((s.m._known((a,c)),s.m._known((a,c,t))),
                             ref.recover((a,c),t))


if __name__=='__main__':
    unittest.main()
