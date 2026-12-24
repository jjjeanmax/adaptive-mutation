"""Passive two-view tests without incident timestamps or raw logs."""
import json
import unittest

from phase_background import fragments, dictionary, BackgroundStream
from phase_replay.background_check import PIN, HERE, frozen
from phase_replay.background_fit import frames, SOURCES


class BackgroundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.heads = frozen(PIN)

    def test_require_two_families_and_ten_occurrences(self):
        word = [0,45,15,0]
        events = [(i+.001*j,k) for i in range(10) for j,k in enumerate(word)]
        self.assertEqual(dictionary([('a',events)]),[])
        self.assertEqual(dictionary([('a',events[:16]),('b',events[16:-4])]),[])
        self.assertEqual(dictionary([('a',events[:16]),('b',events[16:])]),[word])

    def test_longest_match_preserves_fragment_boundaries(self):
        settings = dict(vocabulary=[[0,45,15,0],[0,45,15,0,45]],extra=True)
        s = BackgroundStream(**settings)
        group = [(i*.002,j) for i,j in enumerate([20,0,45,15,0,45,10])]
        self.assertEqual(list(fragments(group,s.lookup)),[group[:1],group[-1:]])
        extra,_ = s.cut(('A','1'),.2,group,SOURCES)
        base,_ = BackgroundStream(vocabulary=settings['vocabulary'],extra=False).cut(
            ('A','1'),.2,group,SOURCES)
        self.assertEqual({k:v for k,v in extra.items() if not k.startswith('residual_')},base)
        self.assertNotIn('residual_current_g20.10',extra)
        self.assertIn('residual_current_g10',extra)
        self.assertIn('residual_current_g20',extra)

    def test_prefix_and_isolation(self):
        model,cfg = self.heads['background']
        s = BackgroundStream(**cfg)
        observed = [(.15,2),(.155,45),(.16,19),(.17,4)]
        x,status = s.cut(('A','1'),.2,observed,SOURCES)
        self.assertFalse(any(k.startswith('residual_') for k in x))
        self.assertTrue(x)
        self.assertEqual((x,status),next(frames(observed+[(.20,20)],cfg)))
        self.assertEqual(s.cut(('A','2'),.2,[],SOURCES),({},'empty_window'))
        s.close(('A','1'))
        self.assertEqual(s.cut(('A','1'),.2,[],SOURCES),({},'empty_window'))
        answer = model.score(*s.cut(('A','2'),.4,[],dict(SOURCES,flow=False)))
        self.assertEqual(answer.reason,'missing_source')
        self.assertEqual(answer.possible,tuple(range(6)))

    def test_results_are_synchronized(self):
        data = json.loads((HERE/'background_result.json').read_bytes())
        self.assertEqual(set(self.heads),{'background','matched','control'})
        self.assertEqual(len(data['r05']['runs']),36)
        for key,row in data.items():
            if key=='r05':
                continue
            self.assertEqual(len(row['runs']),72)
            self.assertEqual(row['faults']['intact'],row['faults']['payload'])
            t = row['timing']
            self.assertEqual(row['methods']['background']['all']['confusion'],t['confusion'])
            for q,n in enumerate(t['denominators']):
                self.assertEqual(q in t['pass_phase'],5*t['timely_same_state'][q]>=4*n and
                                 20*t['excluded'][q]<=n)
            for name in ('background','matched','control'):
                for pair in row['methods'][name]['paired'].values():
                    self.assertEqual(sum(pair[k] for k in ('better','same','worse')),36)

    def test_pin(self):
        with self.assertRaises(ValueError):
            frozen('1'*64)
