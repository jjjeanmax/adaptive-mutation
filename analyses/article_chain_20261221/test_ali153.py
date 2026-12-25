"""Synthetic tests and public aggregate identities, without a local shard."""
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import random
import unittest

try:
    import numpy as np
except ImportError:
    np = None
else:
    import ali153 as a


def sample(lines):
    return a.parse(BytesIO(a.HEADER+b'\n'+'\n'.join(lines).encode('ascii')))


@unittest.skipIf(np is None,'NumPy required')
class Synthetic(unittest.TestCase):
    def test_width_token_and_missing(self):
        c,n = sample(['0,t,s,0,rpc,a,i,x,b,j,1',
                      '1,t,s,0,rpc,a,i,x,b,UNKNOWN_POD_1,none',
                      '2,t,s,1,rpc,a,i,x,b,j,1,1',
                      '3,t,s,4,http,a,i,x,b,j,1'])
        self.assertEqual(n,dict(all_rows=4,rpc=2,other=1,bad_width_or_quote=1,malformed_with_rpc_token=1))
        d = a.analyze(c)
        self.assertEqual(d['eligible'],dict(rows=1,calls=1,traces=1))
        self.assertEqual(d['calls']['link_missing'],1)
        self.assertEqual(d['calls']['missing_in_pair']['rt'],1)
        self.assertEqual(d['calls']['disagree_if_both_present']['timestamp'],1)

    def test_many_calls_in_one_trace(self):
        c,_ = sample(['0,t,s,0,rpc,a,i,x,b,j,1']*3+['0,t,s,1,rpc,a,i,x,b,j,1'])
        d = a.analyze(c)
        self.assertEqual(d['calls']['more'],1)
        self.assertEqual(d['calls']['one'],1)
        self.assertEqual(d['windows']['endpoints/1']['multi_calls'],0)

    def test_service_and_instances(self):
        c,_ = sample(['0,t,s,0,rpc,a,i,x,b,j,1','0,t,s,0,rpc,a,i,x,b,k,1',
                      '0,u,y,0,rpc,a,i,x,b,j,1','1,v,s,0,rpc,a,i,x,b,j,1'])
        d = a.analyze(c)
        self.assertEqual(d['calls']['link_complete_disagrees'],1)
        w = d['windows']
        self.assertEqual(w['instances_service/1']['multi_groups'],0)
        self.assertEqual(w['instances_service/10']['multi_calls'],2)
        self.assertEqual(w['instances/1']['multi_rows'],2)
        self.assertEqual(w['endpoints/1']['multi_rows'],3)
        self.assertEqual(w['endpoints/1']['multi_calls'],2)
        self.assertEqual(w['endpoints/1']['multi_traces'],2)

    def test_duplicate_keys_and_distinct_traces_against_sets(self):
        rng = random.Random(153)
        rows = [(rng.randrange(10),rng.randrange(20),rng.randrange(5),rng.randrange(50))
                for _ in range(500)]
        groups = defaultdict(list)
        for x,y,t,k in rows:
            groups[x,y].append((t,k))
        bad = [v for v in groups.values() if len({r[0] for r in v})>1]
        result = a.grouped(*np.array(rows,dtype=np.uint32).T)
        self.assertEqual(result['groups'],len(groups))
        self.assertEqual(result['multi_groups'],len(bad))
        self.assertEqual(result['multi_rows'],sum(map(len,bad)))
        self.assertEqual(result['multi_calls'],len({k for v in bad for _,k in v}))
        self.assertEqual(result['multi_traces'],len({t for v in bad for t,_ in v}))

    def test_no_unknown_keys_or_bad_time(self):
        with self.assertRaises(ValueError):
            a.analyze(sample(['0,UNKNOWN,s,0,rpc,a,i,x,b,j,1'])[0])
        with self.assertRaises(ValueError):
            sample(['180000,t,s,0,rpc,a,i,x,b,j,1'])


class Aggregate(unittest.TestCase):
    def test_accounting(self):
        d = json.loads(Path(__file__).with_name('ali153.json').read_text(encoding='ascii'))
        rows,keys = d['rows'],d['calls']
        self.assertEqual(rows['all_rows'],rows['rpc']+rows['other']+rows['bad_width_or_quote'])
        self.assertEqual(keys['keys'],keys['one']+keys['two']+keys['more'])
        self.assertEqual(keys['two'],keys['link_complete_agrees']+keys['link_complete_disagrees']
                         +keys['link_missing'])
        self.assertEqual(len(d['windows']),16)
        for dt in ('1','10','100','1000'):
            win = d['windows']
            for finer,coarser in [('instances_service','instances'),
                                  ('instances_service','endpoints_service'),
                                  ('instances','endpoints'),('endpoints_service','endpoints')]:
                f,c = win[finer+'/'+dt],win[coarser+'/'+dt]
                self.assertGreaterEqual(f['groups'],c['groups'])
                for field in ('multi_calls','multi_traces','multi_rows'):
                    self.assertLessEqual(f[field],c[field])


if __name__=='__main__':
    unittest.main()
