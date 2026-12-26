import base64
import unittest
import zlib

import score202 as s
import score202b as g
import score202c as r
from prepare135 import read, digest, HERE


class VerifyRead202(unittest.TestCase):
    def test_controls(self):
        data = read('sealed202b')
        self.assertEqual(digest(HERE/'sealed202b.json'),g.SEAL)
        saved = read('score202b')
        self.assertEqual(saved['ordinary'],s.ordinary(data['ordinary'],g.spec.NAMES,g.spec.TRIALS))
        for trial in g.spec.TRIALS:
            if trial.endswith('_new'):
                self.assertEqual(data['ordinary'][trial],data['ordinary']['original'])
        self.assertEqual(saved['ordinary']['together/two']['excluded'],0)
        self.assertEqual(saved['ordinary']['double/two']['excluded'],192)
        self.assertFalse(any(row['before_external'] for row in saved['conditions'].values()))

    def test_preceding_episode_groups(self):
        evidence = read('episodes202')
        cases = read('score202b')['archives']
        for mode in s.MODES:
            for label,target in (('all','q1'), ('first','first_q1')):
                v = evidence['counts'][mode+'/'+label]
                self.assertEqual(v['within']+v['earlier'],v['correct'])
                self.assertLessEqual(v['all_earlier'],v['earlier'])
                self.assertEqual(v['correct'],cases['r08b/'+mode+'/two'][target]['correct'])
                self.assertEqual(v['at_boundary'],0)
            self.assertEqual(evidence['counts'][mode+'/first']['within'],0)

    def test_independent_bytes_and_totals(self):
        document = read('sealed202c')
        self.assertEqual(digest(HERE/'sealed202c.json'),r.SEAL)
        earlier = read('score202b')['archives']
        result = read('score202c')
        self.assertEqual(len(document['records']),24)
        for mode in s.MODES:
            diffs = [0,0]
            total = 0
            for i in range(12):
                a,b,gaps,x,y = [zlib.decompress(base64.b64decode(v,validate=True))
                                for v in document['records'][mode+'/'+str(i)]]
                for prev,wide,gap,split,alt in zip(a,b,gaps,x,y,strict=True):
                    self.assertIn(gap,(0,1))
                    if prev!=wide:
                        self.assertEqual((prev,wide),(2,3))
                    if split!=alt:
                        self.assertEqual((split,alt),(2,3))
                    diffs[0] += prev!=split
                    diffs[1] += wide!=alt
                    total += 1
            self.assertEqual(total,6088)
            for k,name in enumerate(('base','two')):
                before = result['counts'][mode+'/'+name]
                after = result['counts'][mode+'/split_'+name]
                self.assertEqual(after['all']['changed'],diffs[k])
                for key in ('all','first_q1','q0','q1','q2','q3','q4','q5'):
                    v = after[key]
                    init = earlier['r08b/'+mode+'/'+name][key]
                    self.assertEqual(before[key]['correct'],init['correct'])
                    self.assertEqual(v['correct'],init['correct']+v['added']-v['lost'])
                    self.assertEqual(v['excluded'],init['excluded']+v['new']-v['restored'])

    def test_gap_counts_are_line_groups(self):
        counts = read('score202c')['groups']
        self.assertEqual(counts['cuts'],sum(counts[k] for k in ('hit','routine','within')))
        self.assertEqual(counts['episode'],counts['hit'])
        self.assertEqual(counts['cuts'],109)
