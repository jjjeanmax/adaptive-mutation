"""Portable review of the response tapes, queues, denominators and gate, no labels required."""
from collections import Counter
import unittest

from test_counts127 import read, digest
from test_live127 import decode


def cases():
    pins = read('pins132')
    for archive, ticks in [('r04',356),('r06',476)]:
        for mode in ('single','bursts'):
            stem = archive+'_'+mode+'132'
            result = read(stem+'_result')
            extra = result.get('different_mask')
            for doc in [result]+([extra] if extra else []):
                name = stem+('_fixed' if extra and doc is result else '_trace')
                yield name, doc, ticks, pins[name+'.json']


class Timing(unittest.TestCase):
    def test_decisions(self):
        names = set()
        for name, result, ticks, pin in cases():
            self.assertEqual(digest(name),pin)
            self.assertEqual(result['sha256'],pin)
            names.add(name+'.json')
            if result['off_plan']:
                self.assertEqual(name,'r04_bursts132_trace')
                continue
            mode = result['mode']
            old = read(mode+'127c_trace') if ticks==356 else read(mode+'127b_trace')['r06']
            for prev, run in zip(old['runs'],read(name)['runs'],strict=True):
                left = decode(prev[1])[:-1]
                right = decode(run[0][1])
                self.assertEqual(len(right),ticks)
                self.assertEqual([x[4 if ticks==356 else 1] for x in left],[x[3] for x in right])
                if ticks==356:
                    self.assertEqual([x[2] for x in left],[x[2] for x in right])
        self.assertEqual(names,set(read('pins132')))

    def test_costs(self):
        for name,result,ticks,_ in cases():
            runs = read(name)['runs']
            self.assertEqual(len(runs),72 if ticks==356 else 216)
            for i,lead in enumerate(('lead25','lead10')):
                for mode,pad in [('measured',0),('delay5',5000000)]:
                    elapsed,missed = [],0
                    for run in runs:
                        times = decode(run[i][2])
                        self.assertEqual(len(times),ticks+i)
                        free = 0
                        for j,cost in enumerate(times):
                            cut = (4+j)*50000000-i*35000000
                            free = max(free,cut)+cost+pad
                            if j>=i:
                                elapsed.append(free-cut)
                                missed += free>225000000+(j-i)*50000000
                    elapsed.sort()
                    n = len(elapsed)
                    d = result[lead][mode]['delay']
                    self.assertEqual(d['n'],n)
                    self.assertEqual(d['median_ns'],elapsed[n//2-1:n//2+1])
                    self.assertEqual(d['max_ns'],elapsed[-1])
                    self.assertEqual(d['p95_ns'],elapsed[(95*n-1)//100])
                    self.assertEqual(d['past_use'],missed)
                    self.assertEqual(d['expired'],sum(t>=250000000 for t in elapsed))

    def test_strata(self):
        for name,result,ticks,_ in cases():
            for lead in ('lead25','lead10'):
                for mode in ('measured','delay5'):
                    data = result[lead][mode]
                    self.assertEqual(data['passed'],all(data['criteria'].values()))
                    n = data['delay']['n']
                    for rule,item in data['results'].items():
                        common = 0
                        groups = Counter()
                        totals = {k:Counter() for k in item['passed']}
                        for profile in item['profiles'].values():
                            both = set(range(6))
                            for when,tot in totals.items():
                                cells = profile[when]['cells']
                                self.assertEqual([len(x) for x in cells],[6]*4)
                                ok = set(range(6))
                                for row in cells:
                                    for q,c in enumerate(row):
                                        tot.update(c)
                                        k = sum(c.values())
                                        if not k or 5*c.get('correct',0)<4*k or 20*c.get('wrong',0)>k:
                                            ok.discard(q)
                                self.assertEqual(sorted(ok),profile[when]['passed'])
                                groups[when] += len(ok)
                                both.intersection_update(ok)
                            common += len(both)
                        self.assertEqual(common,item['all_passed'])
                        self.assertEqual(dict(groups),item['passed'])
                        for when,tot in totals.items():
                            self.assertEqual(tot,Counter(item['totals'][when]))
                            self.assertEqual(sum(tot.values())+(data['delay']['too_late'] if when=='receipt' else 0),n)
