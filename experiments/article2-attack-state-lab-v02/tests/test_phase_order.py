"""Contract tests for the frozen aggregate comparison. No archive access."""
import json
import unittest

from phase_order import SequenceStream
from phase_replay.order_check import load, HERE, SOURCES
from phase_replay.http_transfer import PIN, frozen


class OrderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.heads = load()[0]

    def test_isolation_close_and_zero_lookahead(self):
        a,b = ('s','a'),('s','b')
        obs = SequenceStream()
        obs.cut(a,.2,[(.19,1)],SOURCES)
        x,_ = obs.cut(b,.2,[(.19,2)],SOURCES)
        self.assertNotIn('u1',x)
        with self.assertRaises(ValueError):
            obs.cut(a,.4,[(.4,1)],SOURCES)
        with self.assertRaises(ValueError):
            obs.cut(a,.4,[(.38,1),(.29,2)],SOURCES)
        y,_ = obs.cut(a,.4,[(.2,2)],SOURCES)
        self.assertIn('u1',y)
        self.assertNotIn('u1',obs.cut(b,.4,[],SOURCES)[0])
        obs.close(a)
        again,_ = obs.cut(a,.2,[(.19,2)],SOURCES)
        self.assertEqual(again,x)

    def test_inside_group_order_control(self):
        def frame(seq, flag):
            return SequenceStream(ordered=flag).cut(
                ('s','t'), .2, [(.100+i*.003,j) for i,j in enumerate(seq)], SOURCES)[0]
        self.assertNotEqual(frame([1,5],True),frame([5,1],True))
        self.assertEqual(frame([1,5],False),frame([5,1],False))

    def test_masked_size(self):
        def frame(j):
            return SequenceStream(sizes=False).cut(('s','t'), .2, [(.12,j)], SOURCES)
        self.assertEqual(frame(0),frame(4))
        self.assertNotEqual(frame(0),frame(20))

    def test_source_loss_and_recovery(self):
        model,cfg = self.heads['ordered']
        scope = ('session','scope')
        obs = SequenceStream(**cfg)
        lost = dict(SOURCES, flow=False)
        for k, expected in enumerate(('missing_source','recovering','recovering','recovering','empty_window')):
            row,reason = obs.cut(scope,(k+1)*.2,[],SOURCES if k else lost)
            self.assertEqual(reason,expected)
            result = model.score(row,reason)
            self.assertEqual(result.possible,tuple(range(6)))
            self.assertEqual(len(result.probabilities),6 if k==4 else 0)

    def test_no_unknown_terms_forced_into_actions(self):
        model,_ = self.heads['ordered']
        self.assertEqual(model.score({'unknown':1},'observed').reason,'unseen')
        with self.assertRaises(ValueError):
            model.score({'n1':float('nan')},'observed')

    def test_artifacts_match_and_http_is_separate(self):
        self.assertEqual(set(self.heads), {'ordered','unordered','without_size'})
        self.assertEqual(self.heads['ordered'][0].threshold,.86)
        self.assertEqual(frozen(PIN).threshold,.89)
        with self.assertRaises(ValueError):
            frozen('0'*64)

    def test_delivery_matches_original_confusions(self):
        record = json.loads((HERE/'delivery_trace.json').read_bytes())
        self.assertEqual(len(record['runs']),216)
        result = json.loads((HERE/'order_result.json').read_bytes())
        times = json.loads((HERE/'delivery_result.json').read_bytes())
        runs = {r['run']:r for p in times for r in result[p]['runs']}
        for rid,calls in record['runs']:
            self.assertEqual(len(calls),120)
            self.assertTrue(all(delay>0 and q in range(7) for delay,q in calls))
            self.assertEqual(sum(q==6 for _,q in calls),runs[rid]['ordered'][1])
        self.assertEqual(set(runs),{r[0] for r in record['runs']})
        for p,row in times.items():
            support = result[p]['methods']['ordered']['all']['phases']
            for q,n in enumerate(row['timely_same_state']):
                v = support['q'+str(q)]
                self.assertLessEqual(n,v['correct'])
                self.assertEqual(q in row['pass_phase'],5*n>=4*v['n'] and 20*v['excluded']<=v['n'])
