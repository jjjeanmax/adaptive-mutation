"""Regression checks on the immutable forecasts and receipt records."""
import unittest
from collections import Counter
import attribution173 as effects
import score173t as timing
from score173 import audit_row, read, HERE, digest


class Evidence(unittest.TestCase):
    def test_pins_and_counts(self):
        actual = read('direct173')
        q, t = read('score173'), read('score173t')
        self.assertEqual(len(timing.driver.forecasts()['entries']),264)
        for pin in (actual['sealed'], q['seal'], t['forecasts']):
            self.assertEqual(pin, timing.PIN)
        self.assertEqual(t['time'],digest(HERE/'times173.json'))
        self.assertEqual(digest(HERE/'score173.json'),effects.QUALITY)
        self.assertEqual(digest(HERE/'score173t.json'),effects.TIMING)
        self.assertEqual(t['n'],6088*3*2*4)
        counts = Counter()
        for part,row in actual['rows'].items():
            counts.update(row)
            self.assertEqual(row['positions'],3*row['requests'])
            self.assertEqual(row['unbound'],q['unbound'][part])
            for mode in ('single','clean','bursts'):
                k = f'{part}/{mode}/'
                base = q['scores'][k+'base']['all']
                self.assertEqual(row['requests'],base['total'])
                for choice in ('chosen','missing_only'):
                    audit_row(q['scores'][k+choice]['all'],base)
        self.assertEqual(counts['positions'],597387)
        self.assertIsNone(t['corporate_validation'])
        self.assertIsNone(q['corporate_validation'])

    def test_primary_cannot_trade_off_a_phase(self):
        start = [{'primary':2}]*6
        improved = [{'primary':4}]+start[1:]
        self.assertTrue(timing.compare_primary(start,improved,0)['improved'])
        self.assertFalse(timing.compare_primary(start,improved,-1)['improved'])
        self.assertFalse(timing.compare_primary(start,improved[:-1]+[{'primary':1}],9)['improved'])
        t = read('score173t')
        self.assertFalse(any(t['criteria'].values()))
        self.assertFalse(t['gains']['single/256']['improved'])

    def test_integrity_on_mask_change(self):
        from hashlib import sha256
        masks = ((0,), (1,), (2,))
        pins = [sha256(bytes([i])).hexdigest() for i in (1,2)]
        timing.verify_hash(pins,masks)
        with self.assertRaises(ValueError):
            timing.verify_hash(pins[::-1],masks)
        with self.assertRaises(ValueError):
            effects.diff(Counter(),True,False,True)

    def test_attribution_and_controls(self):
        x, t = read('attribution173'), read('score173t')
        counts = x['counts']
        for k in t['gains']:
            for suffix in ('/','/pairs/'):
                for measure in ('issued','live','primary'):
                    head = k+'/'+measure+suffix
                    cell = Counter(counts[head+'all'])
                    total = Counter()
                    for i in range(6):
                        total.update(counts.get(head+'family'+str(i),{}))
                    self.assertEqual(total, Counter(cell))
                    self.assertEqual(cell['right']-cell['left'],cell['gain']-cell['loss'])
                    self.assertEqual(cell['gain'],cell['same_gain']+cell['changed_gain'])
                    self.assertEqual(cell['changed_loss'],0)
                for name in ('base','chosen'):
                    v = t['own' if suffix=='/' else 'joint'][k+'/'+name+'/all']
                    self.assertLessEqual(v['both'],min(v['primary'],v['second']))
                    self.assertLessEqual(max(v['primary'],v['second']),v['live'])
                    for measure in ('live','primary','both'):
                        self.assertLessEqual(v[measure+'_u100'],v[measure])
        focus = counts['single/256/primary/all']
        self.assertEqual((focus['changed_gain'],focus['same_gain'],focus['loss']),(6,985,886))
        self.assertEqual(counts['single/256/primary/pairs/all']['changed_gain'],0)


if __name__ == '__main__':
    unittest.main()
