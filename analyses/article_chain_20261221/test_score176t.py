"""Passive receipt checks. Neither the DLL nor the private archive is needed."""
import unittest

import score176t as s


class Projected(unittest.TestCase):
    def test_distinct_inputs_at_ingress(self):
        x = s.a.c.Intake(s.a.c.Query('1'*32, '2'*32, 123, 'POST'), 17)
        wire, calls = s.run.fields(((0,x,None),), {0})
        self.assertEqual(wire, (s.c.Missing('1'*32,'2'*32),))
        self.assertEqual(calls, (s.run.Partial('1'*32,'2'*32,'POST',17),))
        self.assertEqual(s.a.c.decode(s.a.c.encode(wire)), wire)
        for resource in (0, 1000000):
            other = x._replace(query=x.query._replace(resource=resource))
            self.assertEqual(s.run.fields(((0,other,None),), {0}), (wire,calls))
        self.assertEqual(s.run.fields(((1,x,None),), {0}), ((x,), (x,)))

    def test_preserve_visible_and_drop_non_singleton_gap(self):
        trace = s.c.model.stored([(3,)*8, (63,63,63,3,2,63,63,2), (63,)*8])
        self.assertEqual(s.run.expected(trace), ((3,3,3),(63,63,2),(63,63,63)))

    def test_no_masks_from_partial_message(self):
        for word, present in ((63,1), (63|63<<6,1), (63|63<<6|2<<12,0)):
            with self.assertRaises(ValueError):
                s.separate(((), [[*range(10),word,present]]))

    def test_receipt_against_both_controls(self):
        row = [0,100,500,700,1100,1200,1300,1400,1500,1600,8,1]
        self.assertEqual(s.outcomes(row,3,700,500)[:4], (True,True,False,False))
        self.assertFalse(s.outcomes(row,3,900,1100)[9])
        self.assertFalse(s.outcomes(row,3,700,500)[5])
        self.assertFalse(any(s.outcomes(row,2,700,500)))
        self.assertFalse(s.bounds(row,200,500)['primary_possible'])
        row[1] = row[2]
        self.assertFalse(any(s.outcomes(row,3,700,500)))


class Recorded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = s.c.read('score176t')

    def test_integrity(self):
        d = self.doc
        self.assertEqual(s.digest(s.HERE/'times176.json'), d['time'])
        self.assertEqual(d['time'], s.TIME)
        self.assertEqual(s.digest(s.HERE/'score176.json'), d['quality'])
        self.assertEqual(s.c.read('times176')['pins'], s.run.pins())
        self.assertEqual(d['n'],109584)
        self.assertIsNone(d['corporate_validation'])
        self.assertEqual(s.criteria(d), d['criteria'])

    def test_control_order_and_every_receipt_without_private_labels(self):
        doc, forecast = s.c.read('times176'), s.run.forecasts()
        rng = s.Random(s.run.SEED)
        total = 0
        for i in range(12):
            for mode in s.c.MODES:
                seq = forecast['entries'][f'r08b/{i}'][1][mode]
                expected = s.run.expected(seq[1:])
                for n in s.a.SIZES:
                    pos = 0
                    key = f'{mode}/{n}/{i}'
                    self.assertEqual(doc['issued_hash'].pop(key),
                                     s.sha256(s.run.flatten(expected)).hexdigest())
                    for order,arms,back in s.a.c.p.p.unpack(doc['batches'].pop(key)):
                        planned = list(s.ARMS)
                        rng.shuffle(planned)
                        self.assertEqual(order,planned)
                        self.assertEqual(len(arms),3)
                        width = len(arms[0][1])
                        for plain in arms[::2]:
                            s.a.validate(plain,0,(63,)*width)
                        for k, masks in enumerate(s.separate(arms[1])):
                            answers = tuple(z[k] for z in expected[pos:pos+width])
                            s.a.validate(masks,2,answers,back)
                        pos += width
                        total += 1
                    self.assertEqual(pos,len(expected))
        self.assertEqual(total,30720)
        self.assertFalse(doc['batches'] or doc['issued_hash'])

    def test_all_denominators(self):
        d = self.doc
        for mode, count in (('clean',0),('single',598),('bursts',540)):
            for size in (1,256):
                for name in s.PROJECT:
                    prefix = f'{mode}/{size}/{name}/'
                    all_rows = d['scores'][prefix+'all']
                    self.assertEqual(all_rows['n'],6088)
                    self.assertEqual(d['joint'][prefix+'all']['n'],328)
                    hidden = d['scores'].get(prefix+'missing', {})
                    self.assertEqual(hidden.get('n',0),count)
                    visible = d['scores'][prefix+'visible']
                    self.assertEqual(visible,d['scores'][f'{mode}/{size}/base/visible'])
                    for column in ('n','primary','second','both'):
                        self.assertEqual(visible[column]+hidden.get(column,0),all_rows[column])
                        self.assertEqual(sum(d['per_run'][prefix+str(i)][column]
                                             for i in range(12)),all_rows[column])
                        self.assertEqual(sum(d['scores'][prefix+'q'+str(q)][column]
                                             for q in range(6)),all_rows[column])

    def test_nested_deadlines_and_windows(self):
        d = self.doc
        for key,cell in d['scores'].items():
            mode,size,_,label=key.split('/')
            window=d['windows'][f'{mode}/{size}/{label}']
            self.assertEqual(cell['issue_right'],cell['missing_correct']+cell['correct'])
            self.assertLessEqual(cell['primary'],window['delivered'])
            self.assertLessEqual(cell['correct_possible'],window['primary_possible'])
            self.assertLessEqual(cell['primary'],cell['correct_possible'])
            self.assertLessEqual(cell['timely_exclusions'],cell['issue_excluded'])
        for name in ('own','joint','per_run'):
            for cell in d[name].values():
                for suffix in ('','_u100'):
                    for small,big in (('both','second'),('both','primary'),('primary','live'),
                                      ('second','live'),('leave_primary','primary')):
                        self.assertLessEqual(cell[small+suffix],cell[big+suffix])
                        self.assertLessEqual(cell[small+'_u100'],cell[small])

    def test_same_paired_receipt(self):
        for key,cell in self.doc['changes'].items():
            mode,size,comparison,field,label = key.split('/')
            refs = self.doc['joint' if label=='pairs' else 'own']
            label = 'all' if label=='pairs' else label
            x,y = (refs[f'{mode}/{size}/{name}/{label}'] for name in comparison.split('-'))
            self.assertEqual(cell['both']+cell['loss'], x[field])
            self.assertEqual(cell['both']+cell['gain'], y[field])
            self.assertEqual(cell['both']+cell['loss']+cell['gain']+cell['neither'],cell['n'])


if __name__ == '__main__':
    unittest.main()
