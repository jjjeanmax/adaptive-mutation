"""Reconcile both passive comparisons without requiring the source archives."""
from collections import Counter
import unittest

import score160 as first
import score160b as second
from score160 import HERE, digest, read, recover


class SeriesChecks(unittest.TestCase):
    def test_locked_inputs(self):
        for suffix, scorer in (('160',first), ('160b',second)):
            raw = read('sealed'+suffix)
            self.assertEqual(digest(HERE/f'sealed{suffix}.json'), scorer.PIN)
            self.assertEqual(read('score'+suffix)['seal'], scorer.PIN)
            self.assertEqual(raw['model'], digest(HERE/f'model{suffix}.json'))
            self.assertEqual(read('model'+suffix)['pins'], scorer.f.pins())
            self.assertEqual(tuple(raw['names']), scorer.NAMES)
            self.assertEqual(len(raw['entries']), 264)

    def test_forecasts_retained_for_each_request(self):
        a,b = (read('sealed'+s)['entries'] for s in ('160','160b'))
        self.assertEqual(a.keys(), b.keys())
        known, lost = Counter(), Counter()
        for key,(n,*old) in a.items():
            source = key.split('/')[0]
            m,*new = b[key]
            self.assertEqual(n,m)
            x,y = recover(old,4)[0], recover(new,4)
            self.assertEqual(x,y[3])
            known[source] += len(x)
            lost[source] += n
        self.assertEqual(known, dict(r08b=6088,test=24355,r06=168686))
        self.assertEqual(lost, dict(r08b=0,test=314,r06=1950))

    def test_outcome_accounting(self):
        for suffix in ('160','160b'):
            data = read('score'+suffix)
            for k,rows in data['results'].items():
                self.assertEqual(first.quality(rows), data['criteria'][k])
                self.assertEqual(Counter(rows['all']),
                                 sum((Counter(rows['q'+str(q)]) for q in range(6)), Counter()))
                for row in rows.values():
                    self.assertEqual(row['total'], row['right']+row['excluded']+row['unknown'])
                if not k.startswith('r08b/'):
                    continue
                name = k.split('/')[1]
                pairs = data['pairs'][name]
                self.assertEqual(Counter(pairs['all']),
                                 sum((Counter(v) for q,v in pairs.items() if q!='all'), Counter()))
                self.assertEqual(pairs['all']['n'],328)
                totals = sum((Counter(data['per_run'][f'{i}/{name}']) for i in range(12)),Counter())
                self.assertEqual(totals['pairs'],pairs['all']['right'])
                for field in ('total','right','excluded','unknown','quiet'):
                    self.assertEqual(totals[field],rows['all'][field])

    def test_no_claim_of_dominance(self):
        for suffix in ('160','160b'):
            data = read('score'+suffix)
            target = read('sealed'+suffix)['names'][0]
            for key,diff in data['comparisons'].items():
                base = key[7:] if key.startswith('versus_') else '159b_'+key
                observed = first.compare(data['results']['r08b/'+base],
                                         data['results']['r08b/'+target],
                                         data['pairs'][base], data['pairs'][target])
                self.assertEqual(diff,observed)
                self.assertFalse(diff['passed'])
        self.assertEqual(data['pairs']['joint']['all']['right'],278)
        self.assertEqual(data['criteria']['r08b/joint'],dict(correct=True,error=False))
        self.assertEqual(data['results']['r08b/joint']['all']['ties_excluded'],79)

    def test_transition_vs_time_available(self):
        data = read('score160b')
        for name,stats in data['transitions'].items():
            for q,row in stats.items():
                self.assertEqual(row['changes'], row['followup'] + row['no_followup'])
                self.assertEqual(row['followup'],row['first_right']+
                                 row['first_excluded']+row['first_covered_ambiguous'])
                self.assertLessEqual(row['right_250_with_room'],row['right_250'])
                self.assertLessEqual(row['right_250'],row['right'])
        self.assertEqual([data['transitions'][n]['q5']['first_right']
                          for n in ('previous','initial','boundary','joint')], [0,0,6,6])
        self.assertEqual([data['transitions']['joint']['all'][f] for f in
                          ('changes','first_right','right_250','right_250_with_room')],[108,78,83,12])

    def test_external_coverage_and_time_origin(self):
        for s in ('160','160b'):
            raw = read('sealed'+s)
            stats = first.external(raw['external'],raw['names'])
            self.assertEqual(stats, read('score'+s)['external'])
            for rows in stats.values():
                self.assertFalse(rows[raw['names'][0]]['passed'])
            for groups,p95,peak,late in read('local'+s).values():
                self.assertEqual(groups,5120)
                self.assertLessEqual(p95,peak)
                self.assertEqual(late>0,peak>=250000000)
