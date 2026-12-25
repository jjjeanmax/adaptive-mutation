"""Check the frozen comparison even without access to the private event bundles."""
import base64
from collections import Counter
import json
from hashlib import sha256
import unittest
import zlib

from test_counts127 import read, digest


def decode(x):
    return json.loads(zlib.decompress(base64.b64decode(x, validate=True)))


class SourceReplay(unittest.TestCase):
    def test_application_disagreements(self):
        for mode in ('single','bursts'):
            doc = read(mode+'127_availability')
            for archive,stem in [('r04','127c'),('r06','127b')]:
                self.assertEqual(doc[archive]['trace'],digest(mode+stem+'_trace'))
                rows = doc[archive]['data']
                for profile,models in rows.items():
                    for method,group in models.items():
                        totals = Counter()
                        for phase,line in enumerate(group['matrix']):
                            n = sum(line.values())
                            expected = Counter(correct=line.get(str(phase),0),
                                               absent=line.get('absent',0),uncertain=line.get('6',0))
                            wrong = n-expected.total()
                            expected['wrong'] = wrong
                            totals.update(expected)
                            for name in ('opportunity','at_request','since_change'):
                                self.assertEqual(sum(group[name][phase].values()),wrong)
                            if archive=='r06' and profile=='all':
                                self.assertEqual(sum((Counter(k[method]['matrix'][phase])
                                                      for i,k in rows.items() if i!='all'),Counter()),
                                                 Counter(line))
                        self.assertEqual(totals,Counter(group['total']))
                        if profile=='all':
                            result = read(mode+stem+'_result')
                            source = (result['actual']['results'][method]['application'] if archive=='r04'
                                      else result['results'][method]['grid'])
                            self.assertEqual(totals,Counter(source['total']))

    def cases(self):
        for mode in ('single','bursts'):
            log = read(mode+'127c_trace')
            result = read(mode+'127c_result')
            self.assertEqual(digest(mode+'127c_trace'),result['trace'])
            self.assertEqual(digest(mode+'127b_trace'),log['proxy'])
            self.assertEqual(digest(mode+'122_earlier'),log['baseline'])
            yield mode,log,result

    def test_trace_states_and_previous_codes(self):
        for mode,log,result in self.cases():
            previous = read(mode+'122_earlier')
            ref = read(mode+'127b_trace')['r04']['runs']
            flags = Counter()
            changed = {k:Counter() for k in log['names'][:4]}
            self.assertEqual(len(log['runs']),72)
            for item,legacy,comparison in zip(log['runs'],previous['runs'],ref,strict=True):
                raw = (json.dumps(item[:3],separators=(',',':'))+'\n').encode()
                self.assertEqual(sha256(raw).hexdigest(),item[3])
                codes = decode(item[1])
                self.assertEqual(len(codes),357)
                for row,before,proxy in zip(codes,decode(legacy[1]),decode(comparison[1]),strict=True):
                    self.assertEqual(row[2],before[4])
                    self.assertEqual(row[6],row[2] if row[1] else 6)
                    self.assertEqual(row[7:],proxy)
                    tag = ''.join(str(int(x)) for x in row[:2])
                    flags[tag] += 1
                    for k,u,w in zip(changed,row[2:6],row[6:],strict=True):
                        if u != w:
                            changed[k].update([tag,'all','history' if row[0]==row[1]
                                              else 'different_flag',f'{w}_to_{u}'])
            self.assertEqual(flags,result['flags'])
            self.assertEqual(changed,result['changes'])

    def test_delay_and_denominators(self):
        for mode,log,result in self.cases():
            for case,extra in [('actual',0),('delay5',5_000_000)]:
                report = result[case]
                delays = []
                arrivals = 0
                for item in log['runs']:
                    backlog = 0
                    for tick,cost in zip(range(4,361),decode(item[2]),strict=True):
                        self.assertGreater(cost,0)
                        backlog = max(0,backlog-50_000_000)+cost
                        delays.append(backlog+extra)
                        arrivals += tick*50_000_000+backlog+extra < 18_000_000_000
                self.assertEqual(report['received'],arrivals)
                self.assertEqual(report['delays_ns']['maximum'],max(delays))
                self.assertEqual(report['delays_ns']['late'],sum(t>250_000_000 for t in delays))
                self.assertEqual(set(report['results']),set(log['names']))
                for values in report['results'].values():
                    self.assertEqual(values['transitions']['all']['n'],270)
                    passed = set(range(6))
                    for key,n in [('application',25632),('request',25704),('receipt',arrivals)]:
                        group = values[key]
                        total = Counter()
                        failures = []
                        for q in range(6):
                            phase = Counter()
                            for i,offset in enumerate(group['cells']):
                                c = Counter(offset[q])
                                phase.update(c)
                                if not c.total() or 5*c['correct']<4*c.total() or 20*c['wrong']>c.total():
                                    failures.append([q,i,c.total(),c['correct'],c['wrong']])
                                    passed.discard(q)
                            self.assertEqual(phase,group['phase'][q])
                            total.update(phase)
                        self.assertEqual(total.total(),n)
                        self.assertEqual(total,group['total'])
                        self.assertEqual(failures,group['failed'])
                    self.assertEqual(sorted(passed),values['all_passed'])
