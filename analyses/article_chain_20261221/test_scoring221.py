import json
import unittest

import score221 as s
from capture221 import HERE, lines, Joint


class Recheck(unittest.TestCase):
    def test_strict_onset_and_missing_label(self):
        rows = [(0,0,4,None,None),(None,None,4,None,None),
                (1,4,4,'unclear',None),(1,4,4,'strict',None)]
        cells = s.grade(rows,bytes([1,1,1,1, 1,1,1,2, 1,1,63,2, 16,16,16,2]))
        self.assertEqual(cells['mix/all']['n'],3)
        self.assertEqual(cells['mix/possible_q4']['n'],1)
        self.assertEqual(cells['mix/strict_q4']['correct'],1)
        self.assertEqual(cells['mix/first_known_q4']['n'],2)
        self.assertEqual(cells['mix/q4']['ambiguous'],1)
        self.assertEqual(cells['mix/q4']['excluded'],0)

    def test_pairing_without_replacement(self):
        key = (0,5,'u','v',27)
        refs = [(0,0,5,None,key)]*2+[(1,5,5,None,key),(1,5,5,None,(*key[:-1],28))]
        self.assertEqual(list(s.pairs(refs)),[(5,0,2)])

    def test_current_failure_cannot_change_current_vote(self):
        data = json.loads((HERE/'model221.json').read_bytes())
        def probe(code):
            pred = Joint(data['phase'],data['owner'])
            events = [(1,0,('GET',0),200),(2,None,0,200),(3,1,('POST',0),code)]
            return [pred.compare(opts) for _,opts in lines(events,0,'clean',pred.tracker)]
        self.assertEqual(probe(200),probe(404))

    def test_archived_counts(self):
        d = json.loads((HERE/'score221.json').read_bytes())
        self.assertEqual(d['seal'],s.LOCK)
        for part,n in s.a.N.items():
            if part not in s.a.PARTS:
                continue
            for mode in s.a.MODES:
                key = part+'/'+mode+'/'
                cells = d['rows']
                self.assertEqual(cells[key+'mix/all']['n']+cells[key+'mix/unresolved']['n'],n)
                self.assertEqual(cells[key+'hard/all']['ambiguous'],n-cells[key+'mix/unresolved']['n'])
        self.assertEqual(cells['r06/clean/mix/strict_q4']['correct'],2)
        self.assertEqual(cells['test/clean/mix/q5']['excluded'],14)
