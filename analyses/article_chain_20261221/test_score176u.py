"""Verify the frozen sensor series without replaying SQLite or requiring labels."""
import unittest
from unittest.mock import patch

import score176u as s


class Sensor(unittest.TestCase):
    def test_extract_only_at_begin(self):
        x = s.a.c.Intake(s.a.c.Query('1'*32,'2'*32,789,'GET'),17)
        sender = s.r.Sensor()
        with patch.object(s.r.source,'sensor',wraps=s.r.source.sensor) as extract:
            sender.batch = (x,)
            wire = (s.c.Missing(x.query.request, x.query.before),)
            self.assertEqual(s.a.c.decode(s.a.c.encode(wire)),wire)
            extract.assert_not_called()
            with patch.object(sender.obs,'begin',wraps=sender.obs.begin) as begin:
                sender.begin(100,wire,complete=True)
                hint = begin.call_args.args[1][0]
                self.assertEqual(hint,s.r.source.Hint('1'*32,'2'*32,'GET',17,False))
                self.assertFalse(hasattr(hint,'resource'))
            extract.assert_called_once()
            self.assertEqual(sender.batch,())

    def test_all_receipts_and_denominators(self):
        sums = {}
        for i,tag,lost,expected,tape in s.verified():
            groups, requests, gaps = sums.get(tag,(0,0,0))
            sums[tag] = groups+len(tape), requests+len(lost), gaps+sum(lost)
            for gap, masks in zip(lost,expected,strict=True):
                if not gap:
                    self.assertEqual(len(set(masks)),1)
                else:
                    self.assertEqual(masks[0],63)
        self.assertEqual(len(sums),6)
        for mode, gaps in (('clean',0),('single',598),('bursts',540)):
            for n in (256,1):
                self.assertEqual(sums[f'{mode}/{n}'],(5120,6088,gaps))


class Results(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = s.c.read('score176u')

    def test_no_external_or_absolute_claim(self):
        d = self.doc
        self.assertEqual(d['time'],s.TIME)
        self.assertEqual(d['quality'],s.digest(s.HERE/'score176b.json'))
        self.assertEqual(d['criteria'],s.gates(d['scores'],d['joint']))
        self.assertEqual(d['n'],109584)
        self.assertIsNone(d['corporate_validation'])
        self.assertFalse(any(v['absolute'] for v in d['criteria'].values()))

    def test_phase_and_run_split(self):
        d = self.doc
        for key in d['criteria']:
            total = d['scores'][key+'/all']
            partial = d['scores'].get(key+'/missing',{})
            visible = d['scores'][key+'/visible']
            self.assertEqual(visible['n']+partial.get('n',0),6088)
            self.assertEqual(d['joint'][key+'/all']['n'],328)
            for field in ('n','primary','second','both'):
                self.assertEqual(total[field],sum(d['scores'][key+f'/q{q}'][field]
                                                  for q in range(6)))
                self.assertEqual(total[field],sum(d['per_run'][key+f'/{i}'][field]
                                                  for i in range(12)))
                self.assertEqual(total[field],visible[field]+partial.get(field,0))

    def test_window_and_receipt(self):
        d = self.doc
        for key,row in d['scores'].items():
            mode,n,_,part = key.split('/')
            window = d['windows'][f'{mode}/{n}/{part}']
            self.assertEqual(row['n'],window['n'])
            self.assertLessEqual(row['primary'],window['delivered'])
            self.assertLessEqual(window['delivered'],window['primary_possible'])
            self.assertEqual(row['issue_right'],row['correct']+row['missing_correct'])
            self.assertLessEqual(d['own'][key]['both_u100'],row['both'])
            self.assertLessEqual(row['primary'],row['correct'])
            self.assertEqual(row['present'],d['scores'][f'{mode}/{n}/base/{part}']['present'])

    def test_delta_against_each_baseline(self):
        for key,cell in self.doc['changes'].items():
            mode,n,name,earlier,k = key.split('/')
            newer = self.doc['scores'][f'{mode}/{n}/{name}/{k}']
            prior = self.doc['scores'][f'{mode}/{n}/{earlier}/{k}']
            self.assertEqual(cell['both']+cell['gain'],newer['primary'])
            self.assertEqual(cell['both']+cell['loss'],prior['primary'])
            self.assertLessEqual(newer[earlier+'_new_timely_exclusions'],
                                 newer[earlier+'_new_exclusions'])


if __name__=='__main__':
    unittest.main()
