"""Verify paired deadlines and full frozen mask identity without private labels."""
import unittest
from collections import Counter

import score177 as s


def row(mask, present=1):
    return [0,100,500,700,1100,1200,1300,1400,1500,1600,mask,present]


class Clock(unittest.TestCase):
    def test_paired_decode_rejects_bad_column_or_order(self):
        rng = s.Random(s.SEED)
        planned = list(s.ARMS)
        rng.shuffle(planned)
        control = [[None,200,None,100,200,1700,1800,None],
                   [[300,None,None,None,None,1200,1300,1400,1500,1600,0,0]]]
        meta = [300,200,500,100,200,1700,1800,400]
        event = [300,500,600,700,1100,1200,1300,1400,1500,1600,63|4<<6|8<<12,1]
        args = ([control,[meta,[event]],[meta,[event]],control],[200,200],[(63,4,8)])
        self.assertEqual(len(s.decode(planned,*args,s.Random(s.SEED))[2]),2)
        with self.assertRaises(ValueError):
            s.decode(planned[::-1],*args,s.Random(s.SEED))
        event[10] ^= 12 << 6
        with self.assertRaises(ValueError):
            s.decode(planned,*args,s.Random(s.SEED))

    def test_strict_correct_and_two_controls(self):
        hits, counts = s.readings(row(16),4,700,500,16)
        self.assertEqual(hits[:4],(True,True,False,False))
        self.assertEqual(counts['delivered'],1)
        self.assertFalse(hits[5])
        self.assertFalse(hits[9])

    def test_timely_exclusion_and_false_quiet(self):
        for mask,quiet in ((1,1),(32,0),(3,0)):
            hits, counts = s.readings(row(mask),4,700,800,mask)
            self.assertFalse(any(hits))
            self.assertEqual(counts['timely_exclusions'],1)
            self.assertEqual(counts['timely_false_quiet'],quiet)

    def test_late_missing_or_tied_cannot_count_as_timely_errors(self):
        tied = row(1)
        tied[1] = tied[2]
        for event,limit in ((row(1),500),(row(63,0),900),(tied,700)):
            _,counts = s.readings(event,4,limit,800,1)
            self.assertEqual(counts['issue_false_quiet'],1)
            self.assertEqual(counts['timely_false_quiet'],0)
            self.assertEqual(counts['timely_exclusions'],0)
        with self.assertRaises(ValueError):
            s.readings(row(32),5,900,900,1)

    def test_absolute_boundary_exclusions_and_unknowns(self):
        n = (4337,760,405,352,157,77)
        cells = [dict(n=x,primary=(4*x+4)//5,issue_excluded=x//20) for x in n]
        self.assertTrue(all(s.absolute(cells)))
        cells[4]['primary'] -= 1
        cells[2]['issue_excluded'] += 1
        self.assertEqual(s.absolute(cells),[True,True,False,True,False,True])


class Recorded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = s.c.read('score177')

    def test_digests_and_all_receipts(self):
        counts = Counter()
        for i,tag,lost,expected,tape in s.verified():
            counts[tag] += len(expected)
        self.assertEqual(len(counts),6)
        self.assertEqual(set(counts.values()),{6088})
        self.assertEqual(self.doc['n'],146112)
        self.assertEqual(self.doc['time'],s.TIME)
        self.assertEqual(self.doc['quality'],s.digest(s.HERE/'score176b.json'))
        self.assertIsNone(self.doc['corporate_validation'])

    def test_denominators(self):
        d = self.doc
        self.assertEqual(d['criteria'],s.gates(d['scores'],d['joint']))
        for key in d['criteria']:
            if key=='speed_win':
                continue
            mode = key.split('/')[0]
            for method in s.METHODS:
                prefix = f'{key}/{method}/'
                total = d['scores'][prefix+'all']
                self.assertEqual(total['n'],6088)
                hidden = d['scores'].get(prefix+'missing',Counter())
                self.assertEqual(hidden['n'],{'clean':0,'single':598,'bursts':540}[mode])
                for field in ('n','primary','timely_exclusions','timely_false_quiet'):
                    self.assertEqual(total[field],sum(d['scores'][prefix+f'q{q}'][field]
                                                      for q in range(6)))
                    self.assertEqual(total[field],sum(d['scores'][prefix+order][field]
                                                      for order in ('original_first','fast_first')))
                    self.assertEqual(total[field],hidden[field]+d['scores'][prefix+'visible'][field])
                    self.assertEqual(total[field],sum(d['per_run'][prefix+str(i)][field]
                                                      for i in range(12)))
                self.assertEqual([d['joint'][prefix+f'q{q}']['n'] for q in range(1,6)],
                                 [300,24,3,0,1])
                for field in ('n','primary'):
                    self.assertEqual(d['joint'][prefix+'all'][field],
                                     sum(d['pair_runs'][prefix+str(i)][field] for i in range(12)))

    def test_gains_losses_and_error_changes(self):
        d = self.doc
        for key, cell in d['changes'].items():
            mode,size,column,what,label = key.split('/')
            table = d['joint'] if label=='pairs' else d['scores']
            label = 'all' if label=='pairs' else label
            first,fast = (table[f'{mode}/{size}/{column}/{m}/{label}'] for m in s.METHODS)
            field = dict(primary='primary',exclusion='timely_exclusions',
                         false_quiet='timely_false_quiet')[what]
            self.assertEqual(cell['both']+cell['gain'], fast[field])
            self.assertEqual(cell['both']+cell['loss'], first[field])
            self.assertEqual(cell['both']+cell['gain']+cell['loss']+cell['neither'],cell['n'])

    def test_nested_deadlines_and_fixed_issues(self):
        d = self.doc
        for key,cell in d['scores'].items():
            mode,size,column,method,label = key.split('/')
            other = d['scores'][f'{mode}/{size}/{column}/original/{label}']
            for field in ('issue_right','issue_excluded','issue_false_quiet'):
                self.assertEqual(other[field],cell[field])
            window = d['windows'][f'{mode}/{size}/{method}/{label}']
            self.assertLessEqual(cell['primary'],window['delivered'])
            self.assertLessEqual(cell['timely_false_quiet'],cell['timely_exclusions'])
            self.assertLessEqual(cell['timely_exclusions'],cell['issue_excluded'])
            for field in ('primary','both','live','second'):
                self.assertLessEqual(cell[field+'_u100'],cell[field])
            self.assertLessEqual(cell['both'],min(cell['primary'],cell['second']))
            self.assertLessEqual(cell['primary'],cell['live'])
        self.assertTrue(all(cell['n']==5108 for cell in d['gaps'].values()))
        self.assertTrue(all(cell['n']==5120 for cell in d['ns'].values()))


if __name__=='__main__':
    unittest.main()
