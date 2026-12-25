"""Tests of conservative, retrospective pre-entry bounds without external files."""
import unittest
from types import SimpleNamespace
import bounds136 as b
from prepare135 import read


def frame(cut,ready,q):
    return SimpleNamespace(cut=cut,ready=ready,ordinary=q)


def cache(*frames):
    return b.Cache([frame(*v) for v in frames])


class EntryBounds(unittest.TestCase):
    def test_window_duration_and_no_duration(self):
        e = dict(occurred_s=0.07,received_s=0.073,latency_ms=25)
        lo = 40_000_000*b.UNIT
        self.assertEqual(b.window(lo,e,True),(lo,45_000_000*b.UNIT))
        self.assertEqual(b.window(lo,e,False),(lo,70_000_000*b.UNIT))
        with self.assertRaises(ValueError):
            b.window(50_000_000*b.UNIT,e,True)

    def test_strict_readiness_and_expiry(self):
        s = cache((0,10,3))
        u = b.UNIT
        self.assertEqual(s.observe(0,11*u-1),({6},'no_point_at_upper',6))
        self.assertEqual(s.observe(0,11*u),({6,3},'ready_inside',3))
        self.assertEqual(s.observe(11*u,b.TTL*u-1),({3},'ready_by_lower',3))
        self.assertEqual(s.observe(11*u,b.TTL*u),({3,6},'no_point_at_upper',6))

    def test_change_between_identical_endpoints(self):
        s = cache((0,10,1),(20,30,6),(40,50,1))
        r = b.classify([0],[1],(11*b.UNIT,60*b.UNIT),s)
        self.assertEqual(r['timing_dependent'],1)
        self.assertEqual(r['constant_point'],0)
        self.assertEqual(r['stable_correct'],0)
        self.assertEqual(r['correct_at_upper'],1)

    def test_repeat_allowed_but_newest_is_late_for_lower_bound(self):
        s = cache((0,10,1),(20,30,1))
        r = b.classify([0],[1],(11*b.UNIT,60*b.UNIT),s)
        self.assertEqual(r['ready_inside'],1)
        self.assertEqual(r['stable_correct'],1)
        self.assertEqual(r['new_snapshot_same_point'],1)

    def test_changing_and_missing_reference(self):
        s = cache((0,10,1))
        u = b.UNIT
        st = [11*u,20*u,30*u]
        labels = [1,2,1]
        r = b.classify(st,labels,(11*u,30*u),s)
        self.assertEqual(r['reference_changes'],1)
        self.assertEqual(r['stable_correct'],0)
        self.assertEqual(b.classify(st,labels,(0,20*u),s)['unlabelled_left'],1)
        self.assertEqual(b.classify(st,labels,(20*u,20*u),s)['always_wrong'],1)

    def test_expired_before_replacement(self):
        u = b.UNIT
        s = cache((0,10,3),(b.TTL,b.TTL+4,3))
        self.assertEqual(s.observe(11*u,(b.TTL+5)*u)[0],{3,6})
        self.assertEqual(cache((0,b.TTL,5)).observe(0,(b.TTL+1)*u)[0],{6})

    def test_malformed_record(self):
        with self.assertRaises(ValueError):
            cache((0,10,1),(20,20,2))
        with self.assertRaises(ValueError):
            cache((3,8,2),(4,7,2))

    def test_aggregate_balance_and_matched_denominators(self):
        doc = read('bounds136_result')
        self.assertEqual(doc['runs'],216)
        for key,t in doc['scores'].items():
            for names in [('ready_by_lower','ready_inside','no_point_at_upper'),
                          ('only_unknown','constant_point','variable_answer'),
                          ('unlabelled_left','reference_changes','reference_stable')]:
                self.assertEqual(sum(t.get(k,0) for k in names),168686)
            self.assertEqual(t['reference_stable'],sum(t.get(k,0) for k in (
                'stable_correct','stable_unknown','timing_dependent','always_wrong')))
            self.assertEqual(t['reference_stable'],sum(doc['by_phase'][key+'/'+str(q)]['n'] for q in range(6)))
            self.assertLessEqual(t['stable_correct'],t['correct_at_upper'])
            for label,n in zip(('0_3','0_5','3_3','5_5'),(26,7,25,8),strict=True):
                row = doc['pairs'][key+'/'+label]
                self.assertEqual(row['n'],n)
                self.assertLessEqual(row['both_correct'],min(row['constant_point'],row['same_reference']))
        for mode in ('single','bursts'):
            tight = doc['scores'][mode+'/duration']
            crude = doc['scores'][mode+'/order']
            for k in ('reference_stable','stable_correct','constant_point'):
                self.assertGreaterEqual(tight[k],crude[k])
