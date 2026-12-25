"""Report reconciliation and immutable forecast checks, no original rows needed."""
from collections import Counter
import unittest

import score159 as first
import score159b as second
from score159 import read,digest,HERE,c,quality


class MissingCases(unittest.TestCase):
    def test_committed_inputs(self):
        for suffix,pin in [('',first.PIN),('b',second.PIN)]:
            tape=read('sealed159'+suffix)
            self.assertEqual(digest(HERE/f'sealed159{suffix}.json'),pin)
            self.assertEqual(read('score159'+suffix)['source'],pin)
            self.assertEqual(len(tape['entries' if suffix else 'hashes']),264*4)
        self.assertEqual(read('sealed159')['code'],c.pins())
        self.assertEqual(read('sealed159b')['program'],second.d.pins())

    def test_coverage(self):
        for suffix in ('','b'):
            data=read('score159'+suffix)
            for k,rows in data['results'].items():
                part,mode,kind=k.split('/')
                n=dict(test=24355,r06=168686,order=6088,r08b=6088)[part]
                self.assertEqual(rows['all']['total'],n)
                self.assertEqual(data['criteria'][k],quality(rows))
                self.assertEqual(sum((Counter(rows[f'q{i}']) for i in range(6)),Counter()),
                                 Counter(rows['all']))
                for x in rows.values():
                    self.assertEqual(x['total'],x['right']+x['excluded']+x['unknown'])
                if part=='r08b':
                    pairs=data['pairs'][k]
                    self.assertEqual(Counter(pairs['all']),sum((Counter(v) for q,v in
                                     pairs.items() if q!='all'),Counter()))
                    self.assertEqual(pairs['all']['n' if suffix else 'total'],328)

    def test_correct_does_not_count_partial_exclusions(self):
        cell=Counter()
        first.tally(cell,6,0,63,2)
        self.assertEqual((cell['right'],cell['excluded'],cell['unknown']),(0,1,0))
        first.tally(cell,6,1,63,2)
        self.assertEqual((cell['right'],cell['excluded'],cell['unknown']),(0,1,1))
        first.tally(cell,2,1,63,2)
        self.assertEqual((cell['right'],cell['excluded'],cell['unknown']),(1,1,1))

    def test_containment(self):
        a,b=read('score159'),read('score159b')
        for k,r in a['results'].items():
            if k.endswith('/set'):
                for x in r.values():
                    self.assertEqual(x['dropped_full'],0)
                    self.assertEqual(x['extra_errors_vs_full'],0)
        for k,r in b['results'].items():
            part,mode,kind=k.split('/')
            for q,v in r.items():
                self.assertEqual(v['excluded']+v['restored']-v['new_error'],
                                 b['results'][part+'/'+mode+'/reset'][q]['excluded'])
                if kind in ('screened','no_objects','relaxed'):
                    v0=b['results'][part+'/'+mode+'/compatible'][q]
                    self.assertEqual(v['excluded']+v['prevented'],v0['excluded'])
                    self.assertEqual(v['right']+v['lost_vs_set'],v0['right'])
                    if kind=='no_objects':
                        self.assertEqual(v['new_error'],0)

    def test_assertions_against_measured_totals(self):
        a,b=read('score159'),read('score159b')
        self.assertEqual(first.compare(a['results'],a['pairs']),a['comparison'])
        self.assertTrue(all(not v['passed'] for v in a['comparison'].values()))
        for name,stats in b['comparison'].items():
            self.assertEqual(second.compare(b['results'],b['pairs'],name),stats)
        self.assertEqual(a['pairs']['r08b/single/set']['all']['right'],263)
        self.assertEqual(a['pairs']['r08b/bursts/set']['all']['right'],265)
        self.assertEqual(a['pairs']['r08b/empty/set']['all']['right'],0)

    def test_local_time_was_per_group(self):
        for name,r in read('local159b').items():
            n,p95,peak,late=r
            self.assertEqual(n,5120)
            self.assertLessEqual(p95,peak)
            self.assertEqual(peak>=250000000,late>0)
