"""Regression checks for notification and source reconciliation."""
from collections import Counter
import unittest

import score136b as w
from score136b import b,m,MS,NAMES,UNIT
from prepare135 import read,HERE,digest


class JoinedReturns(unittest.TestCase):
    def test_strict_delivery_and_individual_expiry(self):
        v=w.View([(15,13,3,[0,1,1,0,1],[30,40,50,60,70])])
        self.assertEqual(v.at(15*UNIT),(6,)*5)
        self.assertEqual(v.at(15*UNIT+1),(0,1,1,0,1))
        self.assertEqual(v.at(50*UNIT),(6,6,6,0,1))
        self.assertEqual(v.at(70*UNIT),(6,)*5)

    def test_watermark_does_not_read_boundary(self):
        lanes=[[(25*MS,200)],[]]
        reports,_=b.records(lanes,[],'single',('clear',1),0,[1]*959)
        p=[m.json.loads(p) for t,src,p in reports if src==3]
        self.assertEqual(p[0][0][:2],[25*MS,0])
        self.assertEqual(p[1][0][:2],[50*MS,1])

    def test_idle_control(self):
        lanes=[[(i*MS,200) for i in [3,9,15]],[]]
        events,_=b.records(lanes,[],'single',('clear',1),0,[1]*959)
        sig,costs,rows=b.replay(events)
        self.assertEqual(sig,b.replay(events,costs,True)[0])
        view=w.View(rows)
        self.assertEqual(view.at(40*MS*UNIT),(6,6,6,0,0))
        self.assertEqual(view.at(400*MS*UNIT),(6,)*5)

    def test_source_can_distinguish_a_missing_notification(self):
        lanes=[[(i*MS,200) for i in [3,9,15]],[(i*MS,200) for i in [60,65,70]]]
        for case in ('transport','source','common'):
            seq=[lanes[0],lanes[1][:2]] if case=='common' else lanes
            events,_=b.records(seq,[],'single',('clear',1),0,[1]*959,None if case=='common' else case)
            _,_,out=b.replay(events)
            v=w.View(out).at(110*MS*UNIT)
            self.assertEqual(v[1],1)
            self.assertEqual(v[4],1 if case=='common' else 6)

    def test_archive_balances(self):
        pins=read('pins136b')
        for part in b.PARTS:
            for mode in m.old.STREAM:
                k=b.name(part,mode)
                tape=read(k+'_trace')
                self.assertEqual(pins[k+'_trace.json'],digest(HERE/(k+'_trace.json')))
                self.assertEqual(tape['meta'],b.meta(part,mode,tape['meta']['signal']))
                d=read(k+'_result')
                self.assertEqual(d['tape'],pins[k+'_trace.json'])
                n=216 if part=='r06' else 36
                self.assertEqual(len(tape['runs']),n)
                for case,r in d['cases'].items():
                    self.assertEqual(r['n'],n)
                    self.assertEqual(r['transitions'],835 if part=='r06' else 139)
                    for grid,target in [('http',170636 if part=='r06' else 24669),('grid',476*n)]:
                        for name in NAMES:
                            key=grid+'/'+name
                            expected=Counter(r['totals'][key])
                            self.assertEqual(expected.total(),target)
                            classes=[Counter(v) for z,v in r['groups'].items() if z.startswith(key+'/')]
                            self.assertEqual(sum(classes,Counter()),expected)
                            self.assertEqual(r['passed'][key],sum(map(w.enough,classes)))
                            self.assertEqual(sum((Counter(x['counts'][key]) for x in r['runs']),Counter()),expected)
                        self.assertEqual(r['passed'][grid+'/joint'],18 if part=='r06' else 6)
                    if part=='r06':
                        self.assertEqual(r['routine_pair'].get('joint',0),0)
                        self.assertEqual(r['routine_pair']['n'],36)
                if part=='r06':
                    self.assertEqual(d['faults']['common']['joint'],18)
                    for fault in ('transport','source'):
                        self.assertEqual(d['faults'][fault].get('joint',0),0)
                        self.assertEqual(d['faults'][fault]['confirm'],18)
                    self.assertFalse(d['cases']['clear1']['accepted'])
                else:
                    self.assertEqual(d['cases']['loss10']['accepted'],mode=='single')
