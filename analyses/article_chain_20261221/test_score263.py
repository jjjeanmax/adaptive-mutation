from collections import Counter
import json
from pathlib import Path
import unittest

import score263 as language
import score263b as policy
import score263c as delivery
import score263d as paired

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/name).read_bytes())


class TestSeparateEvidence(unittest.TestCase):
    def test_pins(self):
        for suffix,expected in [('',language.SEAL),('b',policy.LOCK),('c',delivery.LOCK)]:
            data = (HERE/('forecasts263'+suffix+'.json')).read_bytes().replace(b'\r\n',b'\n')
            self.assertEqual(language.sha(data),expected)

    def test_timing_seals(self):
        for suffix,expected in [('c',delivery.TIMING),('d',paired.TIMING)]:
            data = (HERE/('timing263'+suffix+'.json')).read_bytes().replace(b'\r\n',b'\n')
            self.assertEqual(language.sha(data),expected)

    def test_all_pairs(self):
        rows = [('g','d',False,t,'o','s',dict.fromkeys(('length','fields','first','current'),p)) for t,p in [
            ('ALLOW','consistent'),('ALLOW','unknown'),('BLOCK','conflict'),('BLOCK','conflict')]]
        result = language.tally(rows,['current'])
        self.assertEqual(result['counts']['pairs'],4)
        self.assertEqual(result['methods']['current']['pairs'],2)
        self.assertEqual(result['methods']['current']['whole'],0)
        self.assertEqual(result['methods']['current']['unknown'],1)

    def test_distinct_scopes(self):
        rows = {'g':[('x','relation','task1',(2,0),'present',{'resolved':'present'}),
                     ('y','relation','task2',(2,0),'absent',{'resolved':'absent'})]}
        doc = policy.compare(rows,['resolved'])
        self.assertEqual(doc['structure']['different_keys'],1)
        self.assertNotIn('contrasts',doc['counts'])

    def test_incomplete(self):
        for suffix in ('b','c'):
            d = read('score263'+suffix+'.json')
            self.assertEqual(d['counts']['all/incomplete']['unknown'],1215)
            self.assertEqual(d['counts']['all/incomplete'].get('correct',0),0)
            self.assertEqual(d['counts']['same_size']['groups'],20)

    def test_deadlines(self):
        for at,end,expected in [(5,6,True),(6,6,False),(-1,5,False),
                                (249999999,250000001,True),(250000000,250000001,False)]:
            self.assertEqual(delivery.on_time(at,end),expected)

    def test_first_and_update(self):
        labels = {'x':'absent','y':'present'}
        packet = [2,'work','present',3,4,True]
        early = [1,2,'unknown','compatible',16]
        valid = [6,7,'present','compatible',17]
        a = ['x','y','start','batch',0,[[packet,5]],[valid],7,8355840]
        b = ['x','y','start','immediate',0,[[packet,5]],[early,valid],8,8355840]
        out = paired.run([a,b],labels)
        self.assertEqual(out['pairs']['start/change'],Counter(gain=1))
        self.assertEqual(out['totals']['start/change/immediate']['first_unknown'],1)
        self.assertEqual(out['totals']['start/change/immediate']['stale'],0)

    def test_stale(self):
        labels = {'x':'present','y':'absent'}
        stale = [[1,'work','present',2,3,False],4]
        vote = [5,6,'present','compatible',17]
        rows = [['x','y','old',p,0,[stale],[vote],8,8355840] for p in ('immediate','batch')]
        out = paired.run(rows,labels)
        self.assertEqual(out['totals']['old/change/immediate']['stale'],1)
        self.assertEqual(out['totals']['old/change/immediate']['wrong'],1)

    def test_no_dropped_runs(self):
        d = read('score263d.json')
        self.assertEqual(sum(v['n'] for k,v in d['totals'].items() if '/all/' in k),1032)
        self.assertTrue(all(v['wrong']==v['stale']==0 for v in d['totals'].values()))
        self.assertEqual(sum(d['pairs']['start/change'].values()),44)
