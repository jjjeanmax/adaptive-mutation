"""Boundary and provenance regressions for the paired passive comparison."""
from collections import Counter
from hashlib import sha256
import unittest

from audit171 import verdict
from offset171 import hidden, WIDTHS, HERE, digest
from score171 import audit_row
from score171t import compare_primary, verify_hash
from capture171t import forecasts, masks, read, MODES


class Comparison(unittest.TestCase):
    def test_delivery(self):
        row = [0,1,2,3,4,5,6,7,8,9,4,1]
        control = row.copy()
        self.assertEqual(verdict(row,control,2,4),'met')
        for idx,v,reason in ((1,2,'entry'),(4,2,'row_use_or_limit'),(7,2,'row_use_or_limit')):
            failed = row.copy()
            failed[idx] = v
            self.assertEqual(verdict(failed,control,2,4),reason)
        control[7] = 2
        self.assertEqual(verdict(row,control,2,4),'ordinary')
        row[10:] = [63,0]
        self.assertEqual(verdict(row,control,2,4),'no_delivery')
        self.assertEqual(verdict(row,control,2,63),'not_right')
        with self.assertRaises(ValueError):
            verdict(row[:10]+[4,0],control,2,4)

    def test_denominator(self):
        row = dict(total=10,right=6,excluded=1,unknown=3,gain=2,loss=0,introduced=1,rescued=0)
        ref = dict(total=10,right=4,excluded=0)
        audit_row(row,ref)
        with self.assertRaises(ValueError):
            audit_row(dict(row,total=9,unknown=2),ref)
        with self.assertRaises(ValueError):
            audit_row(dict(row,excluded=0,unknown=4),ref)

    def test_no_trade(self):
        def cells(*v):
            return [dict(primary=x) for x in v]
        b = cells(1,2,2,2,2,2)
        c = cells(2,2,2,2,2,2)
        self.assertTrue(compare_primary(b,c,0)['improved'])
        self.assertFalse(compare_primary(b,b,1)['improved'])
        self.assertFalse(compare_primary(b,c,-1)['improved'])
        self.assertFalse(compare_primary(b,cells(5,1,2,2,2,2),1)['improved'])

    def test_same_transport_different_streams(self):
        self.assertEqual(MODES,(0,2,2,3))
        d = forecasts()
        _, base, chosen, _ = masks(d['entries']['r08b/4'][1]['bursts'][1:])
        self.assertNotEqual(base,chosen)
        hashes = [sha256(bytes(x)).hexdigest() for x in (base,chosen)]
        verify_hash(hashes,(base,base,chosen,base))
        with self.assertRaises(ValueError):
            verify_hash(hashes[::-1],(base,base,chosen,base))
        self.assertEqual((base[530],chosen[530]),(63,16))

        _, base, chosen, _ = masks(d['entries']['r08b/2'][1]['bursts'][1:])
        self.assertEqual((base[419],chosen[419]),(63,63))

    def test_equal_frequency_including_boundaries(self):
        for width in WIDTHS:
            counts = Counter()
            for offset in range(10*width):
                counts.update(hidden(53,width,offset))
            self.assertEqual(counts,Counter({i:width for i in range(53)}))
        self.assertEqual(hidden(53,5,49),{0,1,2,3,49,50,51,52})
        for args in ((1,1,10),(1,5,50),(0,1,0),(6,2,0),(3,True,0),(3,1,-1)):
            with self.assertRaises(ValueError):
                hidden(*args)

    def test_loss_sensitivity(self):
        d = read('offset171')
        self.assertEqual(d['parent'],digest(HERE/'shifts171.json'))
        self.assertEqual(len(d['offsets']),180)
        for width in WIDTHS:
            self.assertEqual(sum(d['missed'][f'{width}/{i}/'] for i in range(10*width)),6088*width)
            tag = f'{width}/chosen'
            rows = [d['offsets'][f'{width}/{j}/chosen'] for j in range(10*width)]
            self.assertEqual(sum(r['introduced'] for r in rows),sum(d['additional_errors'][tag].values()))
            self.assertEqual(sum(r['passed'] and r['both'] for r in rows),d['bands'][tag]['joint'])
        self.assertEqual([d['bands'][f'{i}/chosen']['joint'] for i in WIDTHS],[0,1])
        self.assertIsNone(d['timing'])
        self.assertIsNone(d['corporate_validation'])

    def test_phases_and_pairs(self):
        d = read('score171')
        self.assertTrue(d['comparisons']['single/chosen']['passed'])
        self.assertFalse(d['comparisons']['bursts/chosen']['passed'])
        self.assertEqual(d['comparisons']['bursts/chosen']['errors'],[0,1,0,0,0,0])
        for mode in ('single','bursts'):
            for q in (2,3,5):
                self.assertEqual(d['pairs'][mode+'/chosen'][f'q{q}'],
                                 d['pairs'][mode+'/base'][f'q{q}'])
            self.assertNotIn('q4',d['pairs'][mode+'/chosen'])
            self.assertEqual(d['transitions'][mode+'/chosen']['all']['first_right'],
                             d['transitions'][mode+'/base']['all']['first_right'])

    def test_accounting(self):
        t = read('score171t')
        d = read('audit171')
        self.assertEqual(t['time'],d['time'])
        self.assertFalse(any(t['criteria'].values()))
        self.assertIsNone(t['corporate_validation'])
        self.assertEqual(t['n'],146112)
        self.assertEqual(d['additional_exclusions'],{'bursts/q1->q4':1})
        primary = t['gains']['single/256']
        self.assertFalse(primary['improved'])
        self.assertEqual(primary['by_phase'],[126,70,34,22,9,-1])
        self.assertEqual(primary['pairs'],25)
        for tag,outcome in t['changes'].items():
            states = Counter(d['cross'][tag+'/same'])
            states.update(d['cross'].get(tag+'/new',{}))
            self.assertEqual(sum(states.values()),6088)
            self.assertEqual(sum(n for k,n in states.items() if k.endswith('->met') and k!='met->met'),
                             outcome['gain'])
            self.assertEqual(sum(n for k,n in states.items() if k.startswith('met->') and k!='met->met'),
                             outcome['loss'])


if __name__=='__main__':
    unittest.main()
