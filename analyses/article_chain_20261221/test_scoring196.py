import io
import json
import unittest

from allocation196 import prefixes,paths
from collect196 import HERE,pack
from outcome196 import summary
import score196
import score196e


def rows(*items):
    return io.BytesIO(b''.join(pack(r) for r in items))


class Tests(unittest.TestCase):
    def test_reference_needs_both_stamps_same_test(self):
        suite = dict(action='suite_start',name='web-platform-test',time=5)
        start = dict(action='test_start',test='/a/b',time=6)
        end = dict(action='test_end',test='/a/b',time=8,status='OK')
        for stream in (rows(suite),rows(suite,end),rows(suite,start),
                       rows(suite,start,dict(end,test='/c')),rows(suite,start,dict(end,status='SKIP'))):
            self.assertIsNone(summary(stream)['family'])
        self.assertEqual(summary(rows(suite,start,end))['family'],'web-platform')
        corrected = summary(rows(suite,start,dict(end,status='SKIP'),
                                dict(start,time=10),dict(end,time=11)))
        self.assertEqual((corrected['skipped_before'],corrected['test_start']), (1,10))
        with self.assertRaises(ValueError):
            summary(rows(suite,start,dict(end,time=4)))

    def test_no_substring_matches(self):
        seen = prefixes('/a/b/c?d#e')
        self.assertEqual(set(seen),set(paths(['/a','/a/b','/a/b/c'])))
        self.assertFalse(set(seen).intersection(paths(['/a/beta','/','/a/b/c/test'])))
        with self.assertRaises(ValueError):
            prefixes('/a//b')

    def test_both_own_and_neither_neighbor(self):
        u,v = prefixes('/features/1/file'),prefixes('/features/2/file')
        x,y = set(paths(['/features/1'])),set(paths(['/features/2']))
        common = set(paths(['/features']))
        self.assertEqual(score196e.compare(u,v,x,y),'both')
        self.assertEqual(score196e.compare(u,v,x,common),'overlap')
        self.assertEqual(score196e.compare(u,v,y,x),'wrong')
        self.assertEqual(score196e.compare(u,v,set(),y),'unknown')

    def test_reconstruct_seals_and_counts(self):
        s,t = score196.report(),score196e.report()
        self.assertEqual(pack(s),(HERE/'score196.json').read_bytes())
        self.assertEqual(pack(t),(HERE/'score196e.json').read_bytes())
        for part,n in [('first',15),('transfer',25)]:
            data = s[part]
            self.assertEqual(data['counts']['tasks'],n)
            for cell in data['methods'].values():
                self.assertEqual(sum(cell.values()),n)
            c = data['counts']
            self.assertEqual(c['all'],c['mixed']+c['same']+c.get('not_matched',0))
            self.assertIsNone(data['delivery'])
            self.assertIsNone(data['incident_validation'])
        self.assertEqual(t['totals']['all']['tasks'].get('observed_in_time',0),0)
        for tag in ('strict','pairs'):
            c = t['totals']['all'][tag]
            self.assertEqual(c['pairs'],c['distinct'])
            self.assertEqual(c['pairs'],sum(c.get('both_'+s,0)
                             for s in ('wrong','unknown','overlap','both')))
            self.assertEqual(c['double_wrong'],c['known_both'])

    def test_crosscheck_without_prediction_module(self):
        data = json.loads((HERE/'allocation196.json').read_bytes())
        snapshots = json.loads((HERE/'transfer196.json').read_bytes())
        runs = json.loads((HERE/'moz196.json').read_bytes())
        counts = dict(all=0,both=0,ambiguous=0,absent=0,shared_failure=0)
        for group,entries in data.items():
            snapshot = snapshots[group]
            plan = snapshot['lists'] if group not in runs else json.loads((HERE/'dispatch196.json').read_bytes())
            inputs = runs[group] if group in runs else snapshot['data']
            def signature(r):
                return (r['tools'],r['common']['size'],snapshot['extra'][r['task']]['extract']['scope'],
                        [(v['name'],v['size']) for v in r['prior']],plan[r['task']]['packages'])
            for a in inputs['rows']:
                for b in inputs['rows']:
                    i,j = a['task'],b['task']
                    if i>=j or i not in entries or j not in entries or signature(a)!=signature(b):
                        continue
                    counts['all'] += 1
                    x,y = entries[i],entries[j]
                    if any(not e['scheduler'] or e['scheduler']!=e['dispatch'] for e in (x,y)):
                        counts['absent']+=1
                        continue
                    def included(lhs,rhs):
                        return any(k in rhs['scheduler'] for k in lhs['observed'])
                    self.assertTrue(included(x,x) and included(y,y))
                    lr,rl = included(x,y),included(y,x)
                    counts['shared_failure']+=not (lr and rl)
                    counts['ambiguous']+=lr or rl
                    counts['both']+=not (lr or rl)
        self.assertEqual(counts,dict(all=43,both=36,ambiguous=3,absent=4,shared_failure=39))
