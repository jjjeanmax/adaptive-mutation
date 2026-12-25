"""Cross-check sealed passive observations and controls without source bundles."""
from collections import Counter
import unittest
import score136 as s
from score136 import m,MS,UNIT,NAMES
from prepare135 import read,digest,HERE


class Readout(unittest.TestCase):
    def test_strict_delivery_and_expiry(self):
        v=s.View([(11,10,1,18,23,[0,6,1,1]),(25,24,0,50,53,[3]*4)])
        self.assertEqual(v.at(11*UNIT),(6,)*4)
        self.assertEqual(v.at(11*UNIT+1),(0,6,1,1))
        self.assertEqual(v.at(18*UNIT),(6,6,1,1))
        self.assertEqual(v.at(23*UNIT),(6,)*4)
        self.assertEqual(v.at(25*UNIT),(6,)*4)
        self.assertEqual(v.at(26*UNIT),(3,)*4)

    def test_timer_is_not_a_new_observation(self):
        v=s.View([(9,7,1,50,53,[1]*4),(15,14,2,50,53,[1]*4),(17,16,1,50,53,[1]*4)])
        self.assertEqual(v.first(8*UNIT,17*UNIT),[None]*4)
        self.assertEqual(v.first(8*UNIT,18*UNIT),[9*UNIT]*4)

    def test_timer_and_swap(self):
        packets=[(20,0,(1,0))]
        for i in range(3):
            packets.append((MS*(i+1),1,m.Return(0,i+1,MS*(i+1),200)))
        packets += [(k*MS,1,m.Return(1,j,k*MS,200)) for j,k in enumerate([8,12],1)]
        sig,times,out=m.replay(packets)
        self.assertEqual(sig,m.replay(packets,times,True)[0])
        self.assertEqual(out[-2][1],33*MS)
        self.assertEqual(out[-2][-1],[0,6,1,1])
        self.assertEqual(out[-1][1],108*MS)
        self.assertEqual(out[-1][-1],[0,0,0,0])

    def test_freshness_and_class_gate(self):
        self.assertTrue(s.enough(Counter(ok=16,wrong=1,unknown=3)))
        self.assertFalse(s.enough(Counter(ok=17,wrong=2,unknown=1)))
        self.assertFalse(s.enough(Counter()))
        self.assertFalse(s.alarms([(50,12,1,20,50,[0,6,1,1])]))

    def test_primary_tables(self):
        pins=read('pins136')
        self.assertEqual(len(pins),2)
        for mode,expected in [('single',(1248,26,680,1120)),('bursts',(1206,21,686,1119))]:
            key=m.name(mode)
            path=HERE/(key+'_trace.json')
            self.assertEqual(digest(path),pins[path.name])
            raw=read(path.stem)
            self.assertEqual(raw['meta'],m.meta(mode,raw['meta']['signal']))
            self.assertEqual(len(raw['runs']),216)
            doc=read(key+'_result')
            self.assertEqual(doc['tape'],pins[path.name])
            for label,t in doc['cases'].items():
                self.assertFalse(t['accepted'])
                self.assertEqual(t['transitions'],835)
                self.assertEqual(t['routine_pair']['n'],36)
                self.assertEqual(t['routine_pair'].get('confirm',0),int(label!='clear1'))
                for axis,n in [('http',170636),('grid',102816)]:
                    for method in NAMES:
                        k=axis+'/'+method
                        by_run=sum((Counter(r['counts'][k]) for r in t['runs']),Counter())
                        by_group=sum((Counter(c) for z,c in t['classes'].items() if z.startswith(k+'/')),Counter())
                        self.assertEqual(by_run,by_group)
                        self.assertEqual(by_run,Counter(t['totals'][k]))
                        self.assertEqual(by_run.total(),n)
            c=doc['cases']['clear1']['totals']
            b=c['http/base/onset']
            v=c['http/confirm/onset']
            self.assertEqual((b['wrong'],v['wrong'],v['ok'],v['unknown']),expected)
