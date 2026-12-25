import unittest

import stream141 as v
from score141b import PIN, counterexamples


class TestStream(unittest.TestCase):
    def test_analysis_totals(self):
        x = v.read('stream141')
        y = v.read('result141b')
        self.assertEqual(x['trace'],PIN)
        self.assertEqual(x['program'],v.digest(v.HERE/'stream141.py'))
        self.assertEqual(x['observer'],v.digest(v.p.LAB/'phase_request_observer.py'))
        self.assertEqual(len(x['marks']),48)
        for mode,counts in x['reasons'].items():
            self.assertEqual(sum(counts.values()),6088)
            for tag in ('all',*(f'q{q}' for q in range(6))):
                for name,old in (('lab','long'),('prior','base')):
                    now = x['totals'][f'{mode}/{tag}/{name}']
                    original = y['groups'][f'{mode}/{old}/{tag}']
                    for k,n in now.items():
                        self.assertEqual(original[k],n)

    def test_matched_controls(self):
        cells = counterexamples()
        self.assertEqual(len(cells),4)
        for cell in cells.values():
            self.assertFalse(cell['correct_if_routine'])
            self.assertTrue(cell['correct_if_active'])

    def test_consume_before_next(self):
        first = dict(received_s=1,request_id='req',source='http',target='a',path='p',
                     method='GET',server_session_before_id='s')

        def events():
            yield first
            yield dict(received_s=2)
            raise AssertionError('consumed beyond the next timestamp')

        it = v.replay(events(),'clean',0,1,v.p.models())
        self.assertEqual(next(it).reason,'first')
