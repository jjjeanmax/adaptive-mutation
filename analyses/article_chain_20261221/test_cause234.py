"""Audit of q1 returns with no private files required."""
from collections import Counter, defaultdict
import json
import unittest

import cause234 as x


class TestReturns(unittest.TestCase):
    def test_strict_notice(self):
        message = dict(completed_s=3, received_s=4)
        self.assertFalse(x.available(None, 5))
        self.assertFalse(x.available(message, 4))
        self.assertFalse(x.available(message, 4.25, .25))
        self.assertTrue(x.available(message, 4.26, .25))
        self.assertFalse(x.available(dict(completed_s=5, received_s=4), 5))

    def test_impossible_assignments_removed(self):
        output = defaultdict(lambda:defaultdict(Counter))
        x.choices(output, [(2,1,1),(2,1,2)], {0:['q'],1:['q']},
                  [0,1],[(0,1),(1,0)])
        self.assertEqual(output['q']['ordinary']['min_correct'],1)
        self.assertEqual(output['q']['ordinary']['max_correct'],1)
        self.assertEqual(output['q']['retrospective']['min_excluded'],0)
        self.assertEqual(output['q']['retrospective']['max_excluded'],1)
        self.assertEqual(output['q']['retrospective']['max_n'],1)

    def test_no_current_status_or_later_client(self):
        def sample(now_status, received, lost):
            record = dict(observation_end_s=5, truth=[dict(time_s=0,state=4),
                          dict(time_s=3,state=1)], clients=[dict(time_s=received,
                          actor=x.a.REF.ACTORS[1],status=409)],
                          mutations=[dict(completed_s=1,received_s=1,**{'from':'old'})])
            events = [dict(received_s=2,target='old',status=409),
                      dict(received_s=4,occurred_s=3.5,target='old',status=now_status)]
            return x.historical(record,[(1,4,4),(1,1,1)],events,[lost,False],Counter())[1]
        self.assertIn('notice1_server409_1',sample(200,2.5,False))
        self.assertEqual(sample(200,2.5,False),sample(409,2.5,False))
        self.assertIn('notice1_server409_0',sample(409,3,False))
        self.assertIn('notice1_server409_0',sample(409,2.5,True))

    def test_pins_and_counts(self):
        d = json.loads(x.DEST.read_bytes())
        self.assertEqual(d['plan'],x.a.c.digest(x.HERE/'PLAN234.md'))
        self.assertEqual(d['script'],x.a.c.digest(x.HERE/'cause234.py'))
        self.assertEqual(d['local_predictions'],x.current.LOCK)
        self.assertEqual(d['transfer_predictions'],x.previous.LOCK)
        self.assertIsNone(d['timely'])
        self.assertIsNone(d['corporate'])
        for mode,visible,lo,hi in [('clean',61,28,35),('both_bursts',54,29,36)]:
            records = [d['transfer'][f'{p}/{mode}'] for p in x.a.PARTS]
            total = sum((Counter(r['audit']) for r in records),Counter())
            self.assertEqual([total[k] for k in ('n','ambiguous','returns','notice_before',
                'prior_old409','prior_visible409','status409','old_service409','routine409')],
                [223162,2432,61,61,61,visible,175,175,19])
            def add(name):
                return sum((Counter(r['groups'][name]['ordinary']) for r in records),Counter())
            q4 = add('after_q4')
            self.assertEqual([q4[x] for x in ('min_n','max_n','min_excluded','max_excluded')],
                             [503,503,lo,hi])
            self.assertEqual(add('returned')['min_n'],2484)
            self.assertEqual(add('delayed_notice_0')['max_n'],155)
            self.assertEqual(d['local'][f'4/{mode}']['expanded_q1_scale_ns_375000000']['n'],23)
            self.assertEqual(sum(r.get('after_q4',{}).get('excluded',0)
                             for key,r in d['local'].items() if key.endswith('/'+mode)),9)


if __name__ == '__main__':
    unittest.main()
