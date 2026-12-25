"""Small offline replay tests for the two-channel comparison."""
from collections import Counter
import unittest
from unittest.mock import patch

import score135b as w
from score135b import j,s
from prepare135 import read, digest, HERE


class Channels(unittest.TestCase):
    def test_equal_delivery_uses_previous_and_queue_costs(self):
        ticks = [j.Snapshot(1,3,4,0,3),j.Snapshot(4,8,2,2,2)]
        messages = [(0,8*s.UNIT,3,0,6),(1,8*s.UNIT+1,7,1,6),(2,9*s.UNIT,11,0,2)]
        with patch.object(j.time,'perf_counter_ns',side_effect=range(6)):
            _,_,out = j.combine(messages,ticks,[1,2,3])
        self.assertEqual([x[1] for x in out.values()],[1,1,4])
        self.assertEqual([x[-1][3] for x in out.values()],[3,3,2])
        self.assertEqual([x[0] for x in out.values()],[12*s.UNIT,21*s.UNIT,35*s.UNIT])

    def test_local_only_fallback(self):
        end = 2*s.DUE
        self.assertEqual(w.limit('fallback',0,(1,1,6,6,6,1),end),end)
        self.assertEqual(w.limit('fallback',0,(1,1,1,1,1,1),end),s.DUE)
        self.assertEqual(w.limit('ordinary',0,(1,1,1,1,1,1),end),s.DUE)

    def test_both_preserves_wrong_axis(self):
        for state in ('lost','wrong','uncertain','late','early','early_plus1'):
            self.assertEqual(w.both('wrong',state),'wrong')
            self.assertEqual(w.both(state,'wrong'),'wrong')
        self.assertEqual(w.both('early','early_plus1'),'early')
        self.assertEqual(w.both('early','after_return'),'late')
        self.assertEqual(w.both('early_plus1','early_plus1'),'early_plus1')

    def test_seals_and_counts(self):
        pins = read('pins135b')
        self.assertEqual(len(pins),4)
        for file,sig in pins.items():
            stem = file.removesuffix('_trace.json')
            path = HERE/file
            self.assertEqual(digest(path),sig)
            raw = read(path.stem)
            meta = raw['meta']
            self.assertEqual(meta,j.metadata(meta['signal'],meta['local_tape'],meta['channel'],meta['local']))
            self.assertEqual(len(raw['runs']),216)
            result = read(stem+'_result')
            self.assertEqual(result['tape'],sig)
            self.assertFalse(result['accepted'])
            self.assertEqual(result['population']['direct'],170636)
            for key,table in result['totals'].items():
                rebuilt = sum((Counter(r['results'][key]) for r in result['runs']),Counter())
                self.assertEqual(Counter(table),rebuilt)
                self.assertEqual(rebuilt.total(),168686 if key=='line' or key.endswith('_joint') else 170636)
                if key in j.COLUMNS:
                    self.assertEqual(rebuilt,Counter(result['age'][key+'/rest'])+Counter(result['age'][key+'/onset']))
                    self.assertEqual(sum(result['age'][key+'/onset'].values()),3796)
            for k,table in result['classes'].items():
                self.assertEqual(s.gates(Counter(table)),result['gates'][k])

    def test_results_on_matched_pairs(self):
        cases = {('single','clean'):[11,2,10,2],('single','single'):[11,1,9,1],
                 ('bursts','clean'):[10,3,11,4],('bursts','bursts'):[8,2,10,4]}
        for key,expected in cases.items():
            result = read(j.name(*key)+'_result')
            def values(name):
                return [s.gates(Counter(result['pairs'][name+'/'+k+'/joint']))['by_return']
                        for k in s.PAIR_TYPES]
            self.assertEqual(values('ordinary'),expected)
            self.assertEqual(values('prior'),expected)
            self.assertEqual([x-y for x,y in zip(expected,values('local'))],result['gains'])
            for axis,v in result['pairs'].items():
                if axis.endswith('/joint'):
                    self.assertEqual(v.get('early_plus1',0),0)

    def test_transition_subset(self):
        for file,pin in read('pins135b').items():
            stem = file.removesuffix('_trace.json')
            ref = read(stem+'_result')
            detail = read(stem+'_transitions')
            self.assertEqual(detail['tape'],pin)
            counts = Counter()
            for key,c in detail['counts'].items():
                d = Counter(c)
                self.assertLessEqual(d['both'],min(d['previous'],d['cut_before']))
                self.assertLessEqual(max(d['previous'],d['cut_before']),d['wrong'])
                if key.startswith('onset/'):
                    counts += d
            self.assertEqual(counts['n'],3796)
            self.assertEqual(counts['wrong'],ref['age']['ordinary/onset']['wrong'])
