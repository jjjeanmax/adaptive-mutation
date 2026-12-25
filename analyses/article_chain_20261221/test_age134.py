"""Portable verification of eligibility, sequence age, timing and phase gates."""
from collections import Counter
import unittest
from test_live127 import read,digest,decode


class Age(unittest.TestCase):
    def cases(self):
        for name,value in read('pins134').items():
            stem=name[:-5]
            self.assertEqual(value,digest(stem))
            trace=read(stem)
            archive,mode=trace['meta']['archive'],trace['meta']['mode']
            result=read(stem.replace('_trace','_result'))
            self.assertEqual(result['sha256'],value)
            self.assertEqual((archive,mode),(result['archive'],result['mode']))
            tests=archive=='r05'
            old='r05_test_'+mode+'133b_trace' if tests else (
                archive+'_'+mode+'132'+('_fixed' if archive=='r04' and mode=='bursts' else '_trace'))
            self.assertEqual(digest(old),trace['meta']['prior'])
            yield trace,result,[r if tests else r[1] for r in read(old)['runs']]

    def test_limits(self):
        h=[[] for i in range(6)]
        for mode in ('single','bursts'):
            for r in read('r05_validation_'+mode+'133b_trace')['runs']:
                runs=[]
                for i,(q,_,_) in enumerate(decode(r[1])):
                    if q!=6:
                        if not runs or runs[-1][0]!=q or i-runs[-1][2]>5:
                            runs.append([q,i,i])
                        runs[-1][2]=i
                for q,left,right in runs[:-1]:
                    if right-left>=9:
                        h[q].append((right-left+1)*50000000)
        for t,_,_ in self.cases():
            self.assertEqual(t['meta']['limits'],[sorted(g)[(len(g)+4)//5-1] for g in h])
            self.assertEqual(t['meta']['counts'],list(map(len,h)))

    def test_causal(self):
        for t,_,base in self.cases():
            limits=t['meta']['limits']
            pos=0 if t['meta']['archive']=='r05' else 3
            for record,old in zip(t['runs'],base,strict=True):
                prior=6
                seen=-100
                for i,(y,v) in enumerate(zip(decode(old[1]),decode(record[1]),strict=True)):
                    q=y[pos]
                    if q!=6:
                        if q!=prior or i-seen>5:
                            since=i
                        seen,prior=i,q
                    expiry,quiet,combined,short,long=v
                    self.assertIn(quiet,(q,0) if q==6 and i-seen<=3 and prior==0 else (q,))
                    for p,label in [(75,short),(100,combined),(125,long)]:
                        expire=q in (1,3,4) and (i-since)*50000000*100>=limits[q]*p
                        self.assertEqual(label,6 if expire else quiet)
                    self.assertEqual(expiry,combined if q!=6 else 6)

    def test_queue(self):
        for t,r,base in self.cases():
            for kind,pad in [('measured',0),('delay5',5000000)]:
                delay=[]
                for record,old in zip(t['runs'],base,strict=True):
                    ready=0
                    for i,(a,b) in enumerate(zip(decode(old[2]),decode(record[2]),strict=True)):
                        cut=165000000+50000000*i
                        ready=max(ready,cut)+a+b+pad
                        if i:
                            delay.append(ready-cut)
                delay.sort()
                d=r[kind]['delay']
                self.assertEqual(len(delay),d['n'])
                self.assertEqual(d['past_use'],sum(dt>10000000 for dt in delay))
                self.assertEqual(d['p95_ns'],delay[(95*len(delay)-1)//100])
                self.assertEqual(d['expired'],sum(dt>=250000000 for dt in delay))

    def test_class_checks_and_changes(self):
        for _,r,_ in self.cases():
            for kind in ('measured','delay5'):
                row=r[kind]
                for a in row['results'].values():
                    count=0
                    for profile in a['profiles'].values():
                        good=set(range(6))
                        for instant in ('application','request','receipt'):
                            x=profile[instant]
                            ok=set()
                            for q in range(6):
                                hits=[Counter(lane[q]) for lane in x['cells']]
                                if all(h.total() and 5*h['correct']>=4*h.total() and
                                       20*h['wrong']<=h.total() for h in hits):
                                    ok.add(q)
                            self.assertEqual(sorted(ok),x['passed'])
                            good&=ok
                        self.assertEqual(sorted(good),profile['all_passed'])
                        count+=len(good)
                    self.assertEqual(count,a['all_passed'])
                delta=Counter()
                for table in row['changes'].values():
                    for edge,n in table.items():
                        src,dst=edge.split('/')
                        delta[src]-=n
                        delta[dst]+=n
                for key in ('correct','wrong','uncertain','absent'):
                    self.assertEqual(delta[key],sum(sign*row['results'][k]['totals']['application'].get(key,0)
                                     for k,sign in [('strict',-1),('combined',1)]))
                self.assertEqual(row['passed'],all(row['criteria'].values()))
                self.assertFalse(row['passed'])
