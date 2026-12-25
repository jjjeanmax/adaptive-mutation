"""Only the committed, anonymous tapes are required here."""
from collections import Counter
import unittest
from test_live127 import read,digest,decode


class Tapes(unittest.TestCase):
    def cases(self):
        for name,val in read('pins133').items():
            stem=name.replace('_trace.json','')
            self.assertEqual(digest(stem+'_trace'),val)
            trace=read(stem+'_trace')
            result=read(stem+'_result')
            self.assertEqual(result['sha256'],val)
            baseline=stem[:-3]+'132'+('_fixed' if stem=='r04_bursts133' else '_trace')
            self.assertEqual(trace['meta']['previous'],digest(baseline))
            yield trace,result,read(baseline)

    def test_control_and_expiry(self):
        for trace,result,baseline in self.cases():
            for new,old in zip(trace['runs'],baseline['runs'],strict=True):
                prior=decode(old[1][1])
                y=decode(new[1])
                self.assertEqual(len(y),357 if result['archive']=='r04' else 477)
                for k,((expire,fill,full),control) in enumerate(zip(y,prior,strict=True)):
                    q=control[3]
                    if expire!=q:
                        self.assertIn(q,(1,4))
                        self.assertEqual(expire,6)
                    if fill!=q:
                        self.assertEqual(q,6)
                        self.assertEqual(fill,next(u[3] for u in prior[max(0,k-5):k][::-1] if u[3]!=6))
                    self.assertEqual(full,expire if q!=6 else fill)

    def test_queue(self):
        for trace,result,baseline in self.cases():
            for mode,pad in [('measured',0),('delay5',5000000)]:
                delay=[]
                missed=0
                for new,old in zip(trace['runs'],baseline['runs'],strict=True):
                    ready=0
                    for j,(u,v) in enumerate(zip(decode(old[1][2]),decode(new[2]),strict=True)):
                        t=165000000+50000000*j
                        ready=max(ready,t)+u+v+pad
                        if j:
                            delay.append(ready-t)
                            missed+=ready>t+10000000
                delay.sort()
                n=len(delay)
                d=result[mode]['delay']
                self.assertEqual(n,25632 if result['archive']=='r04' else 102816)
                self.assertEqual(d['n'],n)
                self.assertEqual(d['past_use'],missed)
                self.assertEqual(d['p95_ns'],delay[(95*n-1)//100])
                self.assertEqual(d['expired'],sum(v>=250000000 for v in delay))
                self.assertEqual(result[mode]['median_pair_ns'],delay[n//2-1:n//2+1])

    def test_groups_and_counts(self):
        for trace,result,_ in self.cases():
            for mode in ('measured','delay5'):
                r=result[mode]
                self.assertEqual(r['passed'],all(r['criteria'].values()))
                self.assertEqual(set(r['results']),set(trace['meta']['algorithms']))
                for k,value in r['results'].items():
                    groups=0
                    totals={t:Counter() for t in value['passed']}
                    for block in value['profiles'].values():
                        ok=set(range(6))
                        for stage,total in totals.items():
                            cells=block[stage]['cells']
                            self.assertEqual([len(x) for x in cells],[6]*4)
                            for line in cells:
                                for q,c in enumerate(line):
                                    total.update(c)
                                    n=sum(c.values())
                                    if not n or 5*c.get('correct',0)<4*n or 20*c.get('wrong',0)>n:
                                        ok.discard(q)
                        groups+=len(ok)
                    self.assertEqual(groups,value['all_passed'])
                    self.assertEqual(totals,value['totals'])
                    self.assertEqual(sum(totals['application'].values()),r['delay']['n'])
                for field in ('correct','wrong'):
                    a,b=[r['results'][k]['totals']['application'][field] for k in ('episode','strict')]
                    self.assertEqual(a-b,r['families']['strict'][field])
                    plus=sum(x.get('uncertain/'+field,0) for x in r['changes'].values())
                    minus=sum(x.get(field+'/uncertain',0) for x in r['changes'].values())
                    self.assertEqual(a-b,plus-minus)

    def test_calibration_slices(self):
        for trace,result,_ in self.cases():
            key=result['archive']+'_'+result['mode']+'133_conditional'
            doc=read(key)
            self.assertEqual(doc['trace'],result['sha256'])
            self.assertEqual(doc['weights'],trace['meta']['weights'])
            table=doc['tables']
            for name in ('restored','retired','peak','confident','ambiguous','confident_ambiguous'):
                for clock in ('request','scheduled'):
                    suffix='all/'+clock+'/'+name+'/'
                    sums=Counter()
                    for q in range(6):
                        sums.update(table.get(suffix+'q'+str(q),{}))
                    self.assertEqual(sums,Counter(table[suffix+'any']))
                    self.assertLessEqual(sums['correct'],sums['n'])
                    if name=='restored':
                        self.assertGreaterEqual(sums['sum_ppb'],985000000*sums['n'])
                for col in ('sum_ppb','n'):
                    self.assertEqual(table['all/request/'+name+'/any'][col],
                                     table['all/scheduled/'+name+'/any'][col])
