"""Tests for causal replay scoring. No original archive or network is needed."""
import json
from types import SimpleNamespace
import unittest

import verify239 as v


class PrefixComparison(unittest.TestCase):
    def test_no_owner_columns_or_posthoc_schedule(self):
        raw = dict(truth=['excluded'],profile='excluded',events=[],
                   clients=[dict(actor='excluded',time_s=5,actual_response_binding=dict(
                       request_id='a',server_session_id='b',prior_session_id='excluded'))],
                   mutations=[dict(received_s=3,completed_s=2,**{'from':'old','to':'excluded'})])
        out = v.observations(raw)
        self.assertNotIn('excluded',repr(out))
        self.assertEqual(out['clients'][0]['actual_response_binding'],
                         dict(request_id='a',server_session_id='b'))

    def test_return_must_not_claim_an_owner(self):
        q = SimpleNamespace(token='a1',method='GET',service=2)
        row = dict(session='s0',at=5,token=q.token,method=q.method,service=q.service,
                   task=None, version=None, attempt=None, binding='absent', main=3, fixed=63)
        self.assertEqual(v.no_binding(row,'s0',5,q), (3,63))
        for bad in (dict(task='t1'),dict(version=1),dict(attempt='other'),dict(binding='verified'),dict(token='b'),
                    dict(at=6),dict(session='s1'),dict(main=64),dict(fixed=True)):
            with self.assertRaises(ValueError):
                v.no_binding({**row, **bad},'s0',5,q)

    def test_superset_at_both_thresholds(self):
        v.paired((1,2),(3,6))
        for bad in ((2,6),(3,4),(1,66)):
            with self.assertRaises(ValueError):
                v.paired((1,2),bad)

    def test_expansion_does_not_count_as_correct(self):
        restored = v.count(1,3,1,True)
        self.assertEqual((restored['restored'],restored['correct'],restored['first']), (1,0,0))
        lost = v.count(1,3,0,True)
        self.assertEqual((lost['lost'],lost['old_first'],lost['first']), (1,1,0))

    def test_saved_denominators(self):
        raw = json.loads(v.DEST.read_bytes())
        self.assertEqual(raw['baseline'],v.PRIOR)
        self.assertEqual(raw['observed'],dict(groups=10240,absent=12176,cuts=72,cut_groups=15410))
        self.assertEqual(raw['claimed_bindings'],0)
        self.assertIsNone(raw['timely'])
        self.assertIsNone(raw['corporate'])
        previous = json.loads(v.p.DEST.read_bytes())['summary']
        self.assertTrue(raw['replay_equal'])
        self.assertEqual(raw['pins']['verify239.py'],v.a.c.digest(v.Path(v.__file__)))
        self.assertEqual(raw['pins']['observe239.py'],v.a.c.digest(v.Path(v.live.__file__)))
        self.assertEqual(raw['pins']['phase_request_paired.py'],
                         v.a.c.digest(v.a.LAB/'phase_request_paired.py'))
        for mode,summary in raw['summary'].items():
            old = previous[mode+'/no_marker']
            self.assertEqual(summary['old_pair'],old['pair'])
            self.assertEqual(summary['totals']['changed_fixed'],0)
            self.assertEqual(summary['totals']['extra'],0)
            self.assertEqual(summary['no_regression'],summary['totals']['lost']==0)
            self.assertEqual(summary['pair'],sum(q.get('pair',0) for q in summary['phases']))
            self.assertEqual(summary['full'],[4,5,10,11])
            self.assertEqual(sum(r['n'] for r in summary['phases']),6088)
            self.assertEqual(summary['totals']['first_n'],93)
            for before,after in zip(old['phases'],summary['phases'],strict=True):
                for key in ('correct','excluded','first','unknown'):
                    self.assertEqual(before[key],after['old_'+key])
                self.assertEqual(after['correct']+after['lost'],before['correct'])
                self.assertEqual(after['excluded']+after['restored'],before['excluded'])
                self.assertLessEqual(after['single'],after['old_single'])


if __name__ == '__main__':
    unittest.main()
