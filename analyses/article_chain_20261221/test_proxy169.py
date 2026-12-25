"""POST proxy tests with invented rows and public summary invariants."""
from collections import Counter
import unittest

import proxy169 as p


def simulate(status, missing=(), verbs=None, keys=None):
    n = len(status)
    verbs = verbs or ['POST']*n
    keys = keys or ['line']*n
    raw = [(j,(str(j),keys[j],('service','resource'),verbs[j]),(keys[j],status[j]))
           for j in range(n)]
    base = (63,)*n
    payload, counts = p.replay(list(p.c.model.encoded(raw)),status,set(missing),base)
    return list(p.decode(p.b64encode(p.zlib.compress(payload)),base)),counts


class Proxy(unittest.TestCase):
    def test_only_past_replies(self):
        a,b = simulate([200,202,204,400])[0],simulate([200,202,500,400])[0]
        self.assertEqual(a[:3],b[:3])
        self.assertEqual([x.routine for x in a],[63,63,1,1])
        self.assertEqual([x.robust for x in a],[63,63,63,1])
        self.assertEqual(b[3].robust,63)

    def test_non_post_and_unknown_status(self):
        result,count = simulate([999,200,299,300,401],verbs=['POST','GET','POST','POST','POST'])
        self.assertEqual(count,Counter(posts=4,unknown=1,positive=1,negative=2))
        self.assertTrue(all(x==p.Estimate() for x in result))

    def test_loss_obscures_code(self):
        one,counts = simulate([200,201,200,401,200],missing=(1,3))
        two,_ = simulate([200,500,200,200,200],missing=(1,3))
        self.assertEqual(one,two)
        self.assertEqual(counts,Counter(masked=2,positive=3,posts=5))
        self.assertEqual(one[3],p.Estimate())
        self.assertEqual(one[4].routine,1)
        self.assertEqual(one[4].robust,63)

    def test_different_keys(self):
        rows,_ = simulate([200]*8,keys=['x','y']*4)
        self.assertEqual([r.robust for r in rows],[63]*6+[1,1])

    def test_paired_outcomes(self):
        data = p.cell(Counter({(4,63,1):3,(0,63,1):5,(4,1,1):1,(1,63,8):2}))
        self.assertEqual((data['gain'],data['new_false_quiet'],data['new_excluded']),(5,3,5))
        self.assertEqual((data['right'],data['false_quiet'],data['excluded']),(5,4,6))

    def test_frozen_and_partitions(self):
        doc = p.read('proxy169')
        p.verify(doc)
        result = doc['results']
        self.assertIsNone(result['corporate_validation'])
        self.assertIsNone(result['delivery_time'])
        scores = result['scores']
        for part in ('test','r06'):
            for mode in p.c.MODES:
                for field in p.FIELDS:
                    k = f'{part}/{mode}/{field}/'
                    phases = [scores[k+'q'+str(q)] for q in range(6)]
                    runs = [v for t,v in result['runs'].items() if t.startswith(k)]
                    for name,n in scores[k+'all'].items():
                        self.assertEqual(n,sum(x[name] for x in phases))
                        self.assertEqual(n,sum(x[name] for x in runs))
        for mode in p.c.MODES:
            for field in p.FIELDS:
                ext = result['external']
                self.assertEqual(ext[f'agent/{mode}/{field}/all'],ext[f'agent_tie/{mode}/{field}/all'])
                k = f'azure/{mode}/{field}/'
                for name,n in ext[k+'all'].items():
                    if name!='passed':
                        self.assertEqual(n,sum(ext[k+x][name] for x in p.reuse.KINDS))

    def test_changed_evidence_does_not_pass(self):
        doc = p.read('proxy169')
        doc['seal']['checks']['test/clean']['positive'] += 1
        with self.assertRaises(ValueError):
            p.verify(doc)


if __name__ == '__main__':
    unittest.main()
