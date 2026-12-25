"""Review the two registered iterations from portable logs and results only."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent


def read(stem):
    return json.loads((HERE/(stem+'.json')).read_bytes())


def digest(stem):
    return hashlib.sha256((HERE/(stem+'.json')).read_bytes().replace(b'\r\n', b'\n')).hexdigest()


class Review(unittest.TestCase):
    def cases(self):
        for suffix, primary in [('127', 'boundary'), ('127b', 'selective')]:
            for mode in ('single','bursts'):
                name = mode+suffix
                output = read(name+'_result')
                self.assertEqual(digest(name+'_trace'), output['trace'])
                yield suffix, mode, primary, output

    def test_cells(self):
        for _, _, _, doc in self.cases():
            for case in [doc, doc['delay5']]:
                self.assertEqual(case['gate']['passed'], all(case['gate']['conditions'].values()))
                for k, item in case['results'].items():
                    self.assertEqual(item['totals']['n'], 103032)
                    self.assertEqual(sum(v['n'] for v in case['transitions'][k]), 2594)
                    self.assertEqual(item['from_three'][0]['n'], 102)
                    grid = item['grid']
                    failed, seen = set(), set()
                    sums = [Counter() for _ in range(6)]
                    for profile, phase, offset, c in grid['cells']:
                        seen.add((profile,phase,offset))
                        sums[phase].update(c)
                        n = sum(c.values())
                        if 5*c.get('correct',0)<4*n or 20*c.get('wrong',0)>n:
                            failed.add((profile, phase))
                    self.assertEqual(len(seen), 72)
                    self.assertEqual(grid['passed'], 18-len(failed))
                    self.assertEqual(sums, grid['phase'])
                    self.assertEqual(sum(sums,Counter()), grid['total'])
                    self.assertEqual(sum(grid['total'].values()),102816)

    def test_transfers(self):
        for _, _, main, doc in self.cases():
            for case in [doc, doc['delay5']]:
                changes = case['paired']
                totals = {k: item['grid']['total'] for k,item in case['results'].items()}
                for k, table in changes['matrix'].items():
                    self.assertEqual(sum(map(Counter,table.values()),Counter()),totals[main])
                    self.assertEqual(Counter({a:sum(v.values()) for a,v in table.items()}),
                                     Counter(totals[k]))
                for key, values in changes['by_phase'].items():
                    self.assertEqual(sum(map(Counter,values),Counter()),changes['changes'][key])
                    c = Counter(totals['fresh'])
                    for pair,n in changes['changes'][key].items():
                        before,after = pair.split('/')
                        c[before] -= n
                        c[after] += n
                    self.assertEqual(c,Counter(totals[key]))
                    self.assertEqual(changes['families'][key]['n'],108)

    def test_same_operations(self):
        for suffix in ('127','127b'):
            pairs = read('joint'+suffix+'_result')
            left,right = [read(mode+suffix+'_result')['pairs'] for mode in ('single','bursts')]
            for q,n in [('3',26),('5',7)]:
                self.assertEqual(left[q]['cohort'],right[q]['cohort'])
                for rule,metrics in pairs[q].items():
                    a,b = left[q]['data'][rule],right[q]['data'][rule]
                    self.assertEqual((len(a),len(b)),(n,n))
                    for metric,v in metrics.items():
                        self.assertEqual(v,sum(x[metric] and y[metric] for x,y in zip(a,b,strict=True)))

    def test_older(self):
        for suffix, mode, _, doc in self.cases():
            if suffix == '127':
                prior = read(mode+'127_older_result')
                extra = read('equal127')[mode]
                self.assertEqual(prior['trace'], digest(mode+'127_earlier'))
                self.assertEqual(extra['trace'],prior['trace'])
                src = extra['control']['application']['total']
                result = prior['results']
                deltas = extra['differences']
            else:
                result = doc['earlier']['results']
                src = result['matched']['application']['total']
                deltas = {k:v['families_vs_matched'] for k,v in result.items()}
            for rule, v in result.items():
                self.assertEqual(sum(v['application']['total'].values()),25632)
                self.assertEqual(sum(v['request']['total'].values()),25704)
                if rule in deltas:
                    self.assertEqual(deltas[rule]['n'],36)
                    for key in ('correct','wrong'):
                        self.assertEqual(v['application']['total'][key]-src[key],
                                         deltas[rule][key])
