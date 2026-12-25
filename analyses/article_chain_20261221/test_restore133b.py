"""Cross-check frozen families and timing without private archives."""
import unittest
from collections import Counter
from test_live127 import read,digest,decode


class Restore(unittest.TestCase):
    def cases(self):
        for stage,stem in [('validation','selection133b'),('test','test133b_result')]:
            result=read(stem)
            for mode in ('single','bursts'):
                name='r05_'+stage+'_'+mode+'133b_trace'
                data=read(name)
                sample=result['modes'][mode]
                self.assertEqual(sample['tape'],digest(name))
                self.assertEqual(len(data['runs']),36)
                self.assertEqual(data['meta']['eligible'],[])
                self.assertEqual(data['meta']['stage'],stage)
                self.assertEqual(data['meta']['mode'],mode)
                if stage=='test':
                    self.assertEqual(sample['tape'],read('testpins133b')[mode])
                    self.assertEqual(data['meta']['selection'],digest('selection133b'))
                yield data,sample

    def test_accounting(self):
        for data,x in self.cases():
            proposed=Counter()
            times=[]
            for record in data['runs']:
                free=0
                rows,costs=map(decode,record[1:3])
                self.assertEqual(len(rows),477)
                for i,((strict,support,gated),cost) in enumerate(zip(rows,costs,strict=True)):
                    self.assertEqual(strict,gated)
                    cut=165000000+50000000*i
                    free=max(free,cut)+cost
                    if i:
                        times.append(free-cut)
                        if strict!=support:
                            self.assertEqual(strict,6)
                            self.assertLess(support,6)
                            proposed[support]+=1
            self.assertEqual(len(times),17136)
            self.assertEqual(x['late'],sum(t>10000000 for t in times))
            self.assertEqual(x['p95_ns'],sorted(times)[(95*len(times)-1)//100])
            self.assertEqual(x['scores']['strict'],x['scores']['gated'])
            self.assertEqual(x['transitions']['strict'],x['transitions']['gated'])
            self.assertEqual([proposed[i] for i in range(6)],[p['n'] for p in x['phases']])
            for rule in x['scores'].values():
                for when in ('request','application','receipt'):
                    self.assertEqual(sum(rule[when]['total'].values()),17136)

    def test_roster(self):
        for _,sample in self.cases():
            for q in sample['phases']:
                rows=q['breakdown']
                self.assertEqual(len({r['family'] for r in rows}),q['families'])
                for field in ('n','both'):
                    self.assertEqual(q[field],sum(r[field] for r in rows))
                self.assertTrue(all(r['admitted']==0 and r['both']<=min(r['scheduled'],r['request'])
                                    and r['both']>=r['scheduled']+r['request']-r['n'] for r in rows))
                leave=[[q['both']-r['both'],q['n']-r['n']] for r in rows]
                self.assertEqual(leave,q['without'])
                ok=q['n']>=20 and len(rows)>=6 and all(20*h>=19*n and n>0
                    for h,n in leave+[[q['both'],q['n']]])
                self.assertEqual(ok,q['passes'])
        roster=read('selection133b')
        eligible=[i for i in range(6) if all(x['phases'][i]['passes'] for x in roster['modes'].values())]
        self.assertEqual(eligible,roster['eligible'])
        self.assertEqual(eligible,[])
        self.assertEqual(eligible,read('test133b_result')['eligible'])
        self.assertFalse(read('test133b_result')['supported'])

    def test_comparison(self):
        for archive,n in [('r04',25632),('r06',102816)]:
            for mode in ('single','bursts'):
                stem=archive+'_'+mode+'133b'
                cost=read(stem+'_cost')
                doc=read(stem+'_result')
                self.assertEqual(cost['selection'],digest('selection133b'))
                self.assertEqual(cost['source'],digest(stem[:-1]+'_trace'))
                self.assertEqual(doc['cost'],digest(stem+'_cost'))
                times=[decode(row) for row in cost['ns']]
                self.assertEqual(len(times),72 if archive=='r04' else 216)
                self.assertEqual(sum(len(x)-1 for x in times),n)
                self.assertTrue(all(d>0 for row in times for d in row))
                for key in ('measured','delay5'):
                    run=doc['cases'][key]
                    self.assertEqual(run['results']['gated'],run['results']['strict'])
                    self.assertFalse(run['changes'])
                    self.assertEqual(run['delay']['n'],n)
                    self.assertFalse(run['passed'])
