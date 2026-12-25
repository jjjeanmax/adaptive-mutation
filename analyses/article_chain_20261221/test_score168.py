"""Receipt integrity, exact deadlines and disjoint error counts for 168."""
from collections import Counter
from hashlib import sha256
import unittest

import score168 as quality
import score168t as timing
from test_ingress168 import event, plain


class Results(unittest.TestCase):
    def test_hash_for_both_senders(self):
        ref = [1, 63, 8]
        pair = [sha256(bytes(ref)).hexdigest()]*2
        timing.verify_hash(pair, ref)
        for mask in ([], [True,63,8], [0], [64], [1,8,63]):
            with self.assertRaises(ValueError):
                timing.verify_hash(pair, mask)
        with self.assertRaises(ValueError):
            timing.verify_hash([pair[0], '0'*64], ref)

    def test_signed_changes(self):
        x = Counter()
        quality.tally(x, 1, 3, 8)
        self.assertEqual((x['false_quiet'],x['loss'],x['introduced']), (1,1,1))
        quality.tally(x, 9, 3, 1)
        self.assertEqual((x['rescued'],x['unknown'],x['right']), (1,1,0))

    def test_two_independent_reference_clocks(self):
        a,b = plain(),plain()
        obs = event()
        self.assertTrue(timing.robust(obs,a,b,4))
        self.assertFalse(timing.robust(obs,a,b,5))
        a[7] = obs[2]+16
        self.assertFalse(timing.robust(obs,a,b,4))
        self.assertFalse(timing.robust(obs,b,a,4))
        a[7] += 1
        self.assertTrue(timing.robust(obs,b,a,4))
        with self.assertRaises(ValueError):
            timing.robust(obs,a,b,-1)

    def test_absence_does_not_count_as_correct(self):
        m = Counter()
        obs = event()
        obs[10:] = [63,0]
        for issued, ready in ((42,44), (38,41), (38,39)):
            hits = timing.topic(m,obs,3,plain(),plain(),8,[issued,20,45,5,10,75,90,ready],2)
            self.assertFalse(any(hits))
        self.assertEqual((m['missing_correct'],m['issue_right'],m['correct']), (3,3,0))
        for name in ('miss_before_issue','miss_before_ready','miss_other'):
            self.assertEqual(m[name],1)

    def test_no_credit_for_ties_or_ambiguity(self):
        for j in (1,4,7,10):
            obs = event()
            obs[j] = obs[2] if j!=10 else 9
            m = Counter()
            hits = timing.topic(m,obs,3,plain(),plain(),obs[10],[],1)
            self.assertFalse(any(hits))
            self.assertEqual(m['issue_excluded'],0)
        ref = plain()
        ref[7] = event()[2]
        self.assertEqual(timing.topic(Counter(),event(),3,ref,plain(),8,[],1),
                         (False,True,False))

    def test_missing_fields_never_admit_a_singleton(self):
        locked = quality.forecasts()
        scores = quality.read('score168')
        self.assertEqual(scores['seal'], quality.PIN)
        self.assertIsNone(scores['corporate_validation'])
        prev = quality.read('sealed167')
        self.assertEqual(set(locked['entries']),set(prev['entries']))
        totals = Counter()
        for key,(n,entries) in locked['entries'].items():
            part, i = key.split('/')
            self.assertEqual(n,prev['entries'][key][0])
            for case,(count,*trace) in entries.items():
                bound = quality.recover(prev['entries'][key][1][case][1:],3)[0]
                res,history,chosen = quality.recover(trace,3)
                losses = list(quality.r.losses(len(bound),case,int(i)))
                self.assertEqual(count,sum(losses))
                totals[part+'/'+case] += count
                self.assertTrue(all(r & b == r and h in (1,r) and v & h == h
                                    and (not miss or (r,h,v)==(63,63,63))
                                    for b,r,h,v,miss in zip(bound,res,history,chosen,losses,strict=True)))
        self.assertEqual(totals, scores['missing'])

    def test_receipt_partition(self):
        t = timing.read('score168t')
        self.assertEqual(t['time'],timing.digest(timing.HERE/'times168.json'))
        self.assertEqual(t['forecasts'],quality.PIN)
        self.assertEqual(t['n'],146112)
        self.assertIsNone(t['corporate_validation'])
        self.assertEqual(len(t['criteria']),12)
        for key in t['criteria']:
            a = t['scores'][key+'/all']
            self.assertEqual(a['n'],6088)
            self.assertEqual(a['n'],sum(v for k,v in a.items() if k.startswith('cause_')))
            self.assertEqual(a['issue_right'],a['correct']+a['missing_correct'])
            self.assertEqual(a['primary'],a['cause_success'])
            self.assertLessEqual(a['both_uncertainty_100ns'],a['fixed_both_200ns'])
            self.assertLessEqual(a['fixed_both_200ns'],a['both'])
            for prefix in ('pos','q'):
                total = sum((Counter(v) for k,v in t['scores'].items()
                             if k.startswith(key+'/'+prefix)),Counter())
                self.assertEqual(total, Counter(a))
            pairs = t['pairs'][key+'/all']
            self.assertEqual(pairs['n'],328)
            self.assertLessEqual(pairs['both'],min(pairs['primary'],pairs['second']))
            if key.endswith('/ingress'):
                self.assertEqual(a['missing_correct'],sum(v for k,v in a.items()
                                                          if k.startswith('miss_')))
