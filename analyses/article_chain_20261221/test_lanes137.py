"""Regression checks on the two conditional estimates and on paired scoring."""
from collections import Counter
import unittest

import measure137 as a
import score137 as s

U=a.Answer(6,0)
MS=a.b.MS
H=250*MS


def summary(t,signal=True):
    return (a.Prefix(t,3,t-1,signal),a.Prefix(t,0,-1,False))


class Project(unittest.TestCase):
    def test_scoped_updates_and_unknown(self):
        e=a.LaneEstimator()
        e.publish(40,summary(30))
        p=e.forecast(42,a.Answer(5,1000))
        self.assertEqual(p[0],(a.Answer(5,1000),)*2)
        self.assertEqual(a.select(p[1],0,42),1)
        self.assertEqual(a.select(p[1],1,42),32)
        self.assertEqual(a.select(p[1],None,42),33)
        self.assertEqual(a.select(p[1],None,1000),63)
        self.assertEqual(a.select(p[2],False,42),63)
        self.assertEqual(a.select(p[1],0,H+29),63)

    def test_absence_and_expiry(self):
        e=a.LaneEstimator()
        e.publish(40,summary(30))
        e.publish(50,None)
        self.assertEqual(e.forecast(51,U),((U,U),)*3)
        e=a.LaneEstimator()
        e.publish(40,summary(30))
        e.publish(H,(a.Prefix(H,3,29,False),a.Prefix(H,0,-1,False)))
        p=e.forecast(H+29,U)
        self.assertEqual(p[1],(U,U))
        self.assertEqual(p[2][0].phase,0)
        self.assertEqual(p[2][0].expires,H+H)
        self.assertEqual(e.forecast(H+H,U)[2],(U,U))

    def test_invalid_cut_cannot_revive(self):
        for wrong in (summary(51),summary(30),(summary(45)[0],summary(43)[1]),
                      (a.Prefix(45,0,-1,False),a.Prefix(45,0,-1,False))):
            e=a.LaneEstimator()
            e.publish(40,summary(30))
            e.publish(50,wrong)
            e.publish(80,summary(70))
            self.assertFalse(e.valid)
            self.assertEqual(e.forecast(81,a.Answer(1,300)),((U,U),)*3)

    def test_registration_boundary(self):
        row=((a.Answer(1,80),U),)*3
        v=a.View([(10,row)])
        self.assertEqual(v.at(12*a.UNIT,2*a.UNIT),((U,U),)*3)
        self.assertEqual(v.at(12*a.UNIT+1,2*a.UNIT),row)

    def test_local_and_scorer(self):
        self.assertEqual(a.local(a.Answer(3,25),2,24),9)
        self.assertEqual(a.local(a.Answer(3,25),2,25),63)
        self.assertEqual(a.local(U,0,25),1)
        self.assertEqual(s.service_result((8,11,22,1),10,21),(8,True))
        self.assertEqual(s.service_result((8,11,22,1),11,23),(63,False))
        self.assertEqual(s.state(9,3),'unknown')
        self.assertEqual(s.state(9,4),'wrong')
        self.assertEqual(s.state(8,3,True),'late')
        self.assertEqual(s.state(8,3),'ok')

    def test_repeated_frozen_results(self):
        for mode in ('single','bursts'):
            stem='lanes137_'+mode
            doc=a.read(stem+'_result')
            sha,tape=a.old.sealed(stem+'_trace','pins137')
            self.assertEqual(doc['seal'],sha)
            self.assertEqual(doc['script'],a.digest(a.HERE/'score137.py'))
            for part,n,cases in [('test',6,36),('r06',18,216)]:
                self.assertEqual(tape[part]['meta'],a.meta(part,mode))
                self.assertEqual(len(tape[part]['rows']),cases*3)
                for name,row in doc[part].items():
                    for rule in s.RULES:
                        cells=list(map(Counter,row['groups'][rule].values()))
                        self.assertEqual(sum(cells,Counter()),Counter(row['totals'][rule]))
                        self.assertEqual(sum(map(s.enough,cells)),row['passed'][rule])
                        self.assertEqual(len(cells),n)
                        self.assertEqual(sum(row['totals'][rule].values()),row['n']['known'])
                    for k in ('recent','persistent'):
                        self.assertEqual(row['passed'][k],n)
                        self.assertEqual(row['passed'][k+'_union'],0)
                    if name.endswith('plus1'):
                        self.assertEqual(row['passed']['local'],0)
                    if part=='r06':
                        self.assertEqual([row['pairs'][k]['n'] for k in s.PAIR_TYPES],[26,7,25,8])

    def test_independent_recount(self):
        r=a.read('lanes137_bursts_result')['r06']['loss10']
        for k,ok,err in (('stream',542,69049),('recent',75319,2813),('persistent',79198,723)):
            v=r['by'][k+'/routine_active']
            self.assertEqual((v['ok'],v['wrong'],sum(v.values())),(ok,err,80268))
        self.assertEqual([r['pairs'][k]['persistent'] for k in s.PAIR_TYPES],[21,5,21,7])


if __name__=='__main__':
    unittest.main()
