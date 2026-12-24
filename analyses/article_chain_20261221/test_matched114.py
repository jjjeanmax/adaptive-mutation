"""Only fabricated holder data, with no external provenance."""
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import matched114 as m
from test_external105 import fake, fixture, sealed, interval, receipt
from external105 import STEP, pack, parse, Reference


def sample(version='107',at=150_000_000):
    p,a,l,r=fixture(version)
    r['clock']='receiver'
    l['origin']='external'
    pair=dict(case=fake('case'))
    for name,row in zip(('routine','incident'),p['tasks']):
        pair[name]=dict(session=row['session'],task=row['task'],event_ns=at,
                        operation_sha256=fake('same'))
    key=dict(version='matched114/1',plan_sha256=sealed(p)[1],labels_sha256=sealed(l)[1],
             rubric_sha256=fake('predeclared-matching'),pairs=[pair])
    return p,a,l,r,key


def parameters(*parts):
    return [v for part in parts for v in sealed(part)]


def report(*parts):
    return m.score(*parameters(*parts))


class Paired(unittest.TestCase):
    def setUp(self):
        self.p,self.a,self.l,self.r,self.k=self.parts=sample()
        self.pair=self.k['pairs'][0]

    def test_isolated_aggregate_only(self):
        for version in ('105','107'):
            parts=sample(version)
            args=[sys.executable,'-I','-B',str(Path(m.__file__))]
            with tempfile.TemporaryDirectory() as d:
                for i,piece in enumerate(parts):
                    file=Path(d)/str(i)
                    raw,h=sealed(piece)
                    file.write_bytes(raw)
                    args.extend([str(file),h])
                output=subprocess.check_output(args,cwd=d)
            self.assertNotIn(b'pseudonym',output)
            self.assertNotIn(fake('case').encode(),output)
            r=parse(output)
            self.assertEqual(r,report(*parts))
            self.assertEqual((r['eligible'],r['cases'],r['status']),(1,1,'descriptive_only'))
            self.assertEqual(r['models']['agree']['phases'][2]['both_on_time'],1)

    def test_untrusted_or_unreviewed(self):
        for k,v in [('binding','posthoc'),('independent',False),('autonomy','human'),
                    ('review','disputed'),('evidence_sha256',None)]:
            p,a,l,r,h=sample()
            l['tasks'][1][k]=v
            h['labels_sha256']=sealed(l)[1]
            self.assertEqual(report(p,a,l,r,h)['eligible'],0)
        self.r['clock']='replay'
        self.assertEqual(report(*self.parts)['excluded'],{'unverified':1})

    def test_disallow_reuse_and_mismatches(self):
        self.k['pairs'].append(deepcopy(self.pair))
        with self.assertRaises(ValueError):
            report(*self.parts)
        self.k['pairs'].pop()
        self.pair['incident']['operation_sha256']=fake('different')
        with self.assertRaises(ValueError):
            report(*self.parts)
        self.pair['incident']=self.pair['routine']
        with self.assertRaises(ValueError):
            report(*self.parts)

    def test_anchor_strictly_preceding_first_cut(self):
        self.assertEqual(report(*sample(at=5*STEP))['models']['agree']['total']['both_on_time'],1)
        self.assertEqual(report(*sample(at=6*STEP))['models']['agree']['total']['both_on_time'],0)
        with self.assertRaises(ValueError):
            report(*sample(at=7*STEP))

    def test_no_reentry_or_uncertain_boundaries(self):
        ref=Reference([interval(3,0,151),interval(4,151,160),interval(3,160,6*STEP)],6*STEP,False)
        self.assertEqual(m.phase_at_operation(ref,150,4),'crossed')
        ref=Reference([interval(0,0,155,right=10),interval(3,155,6*STEP,left=10)],6*STEP,False)
        self.assertEqual(m.phase_at_operation(ref,150,4),'boundary')
        self.assertEqual(m.phase_at_operation(ref,165,4),3)
        self.assertEqual(m.phase_at_operation(Reference([],6*STEP,False),150,4),'absent')

    def test_wrong_not_erased_by_missing_receipt(self):
        row=next(x for x in self.a['rows'] if x['mode']=='agree' and x['tick']==5
                 and x['task'].startswith('b'))
        row['responses'][0][1]=3
        r=receipt(self.a)
        r['clock']='receiver'
        r['rows']=[x for x in r['rows'] if not (x['task'].startswith('b') and x['tick']==5)]
        t=report(self.p,self.a,self.l,r,self.k)['models']['agree']
        self.assertEqual(t['total']['joint'],{'on_time/missing':1})
        self.assertEqual(t['total']['either_wrong'],0)
        self.assertEqual(t['cases_with_emitted_wrong'],1)

    def test_clock_uncertainty_no_credit(self):
        for x in self.r['rows']:
            if x['tick']==5 and x['task'].startswith('a'):
                x.update(received_ns=7*STEP-1,error_ns=1)
        t=report(*self.parts)['models']['agree']
        self.assertEqual(t['total']['joint'],{'clock_boundary/on_time':1})
        self.assertEqual(t['cases_all_timely'],0)

    def test_unaccounted_tasks_and_unsealed_roster(self):
        self.k['pairs']=[]
        self.assertEqual(report(*self.parts)['unused_tasks'],2)
        args=parameters(*self.parts)
        args[-1]=fake('bad')
        with self.assertRaises(ValueError):
            m.score(*args)
        self.k['labels_sha256']=fake('bad')
        with self.assertRaises(ValueError):
            report(*self.parts)

    def test_several_pairs_share_one_case(self):
        duplicate=deepcopy(self.pair)
        for old,new,side in [('a','x','routine'),('b','y','incident')]:
            duplicate[side]['task']=new*12
            for items in (self.p['tasks'],self.a['rows'],self.l['tasks'],self.r['rows']):
                items.extend([dict(row,task=new*12) for row in items if row['task']==old*12])
        self.k['pairs'].append(duplicate)
        for top in (self.a,self.l,self.k):
            top['plan_sha256']=sealed(self.p)[1]
        self.k['labels_sha256']=sealed(self.l)[1]
        result=report(self.p,self.a,self.l,dict(receipt(self.a),clock='receiver'),self.k)
        self.assertEqual((result['cases'],result['eligible']),(1,2))
        self.assertEqual(result['models']['agree']['largest_case_successes'],2)
        duplicate['case']=fake('other')
        with self.assertRaises(ValueError):
            report(self.p,self.a,self.l,dict(receipt(self.a),clock='receiver'),self.k)


if __name__=='__main__':
    unittest.main()
