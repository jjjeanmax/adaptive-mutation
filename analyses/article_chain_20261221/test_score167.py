"""Cross-check archived outputs, masks, deserialization, and receipt clocks."""
from collections import Counter
import unittest

import score167 as s
import score167t as t
from audit167 import disposition
from test_score164 import event
from phase_request_series import Intake, Query
from phase_request_recovery import Missing


class TestArchive(unittest.TestCase):
    def test_scoped_gaps(self):
        a, b = '1'*32, 'f'*32
        calls = (Intake(Query(a,b,13,'GET'),3), Missing(b,a))
        self.assertEqual(t.c.decode(t.c.encode(calls)), calls)
        for args in ((1,0,2),(0,1,2),(0,0,3)):
            with self.assertRaises(ValueError):
                t.c.decode(t.c.FIELD.pack(a.encode(),b.encode(),*args))
        for payload in (b'', b'x', t.c.encode(calls)[:-1]):
            with self.assertRaises(ValueError):
                t.c.decode(payload)

    def test_forecast_contract(self):
        locked = s.read('sealed167')
        self.assertEqual(s.digest(s.HERE/'sealed167.json'), s.PIN)
        self.assertEqual(locked['pins'], s.cap.pins())
        self.assertEqual(len(locked['entries']), 264)
        table = s.read('score167')
        totals = Counter()
        for key, (unbound, entries) in locked['entries'].items():
            part, i = key.split('/')
            totals[part] += unbound
            full = s.recover(entries['clean'][1:],3)[0]
            for case in s.MODES:
                n, *trace = entries[case]
                bound, visible, stable = s.recover(trace,3)
                losses = list(s.cap.r.losses(len(full),case,int(i)))
                self.assertEqual(n, sum(losses))
                self.assertTrue(all(b & f == f and a & b == a and z in (a, b)
                                    and (not miss or (b,a,z) == (63,63,63))
                                    and (case != 'clean' or a == b == z == f)
                                    for f,b,a,z,miss in zip(full,bound,visible,stable,losses,strict=True)))
        self.assertEqual(totals, table['unbound'])
        self.assertEqual(table['time_ns'], s.elapsed())

    def test_new_errors_are_not_hidden(self):
        cells = Counter()
        s.updates(cells, 1, 3, 63, 8, 1)
        self.assertEqual([cells[k] for k in ('new_exclusions','new_vs_full','false_quiet')],[1,1,1])
        s.updates(cells, 63, 3, 63, 8, 1)
        self.assertEqual(cells['avoided_vs_visible'],1)
        self.assertEqual(cells['new_exclusions'],1)

    def test_deadline_ties(self):
        obs, ordinary = event(), event()
        self.assertEqual(disposition(obs,ordinary,3),'success')
        for field in (1,4,7):
            row = event()
            row[field] = row[2]
            self.assertNotEqual(disposition(row,ordinary,3),'success')
        ordinary[7] = obs[2]
        self.assertEqual(disposition(obs,ordinary,3),'ordinary')
        obs[11] = 0
        self.assertEqual(disposition(obs,ordinary,3),'absent')

    def test_locked_times_and_pairs(self):
        data = t.read('times167t')
        self.assertEqual(t.digest(t.HERE/'times167t.json'),t.TIME)
        self.assertEqual(data['pins'], t.c.pins())
        self.assertEqual(len(data['batches']),72)
        results = t.read('score167t')
        audit = t.read('audit167')
        self.assertEqual(audit['time'], t.TIME)
        self.assertEqual(results['n'],146112)
        for key, cells in audit['breakdown'].items():
            row = results['scores'][key+'/all']
            self.assertEqual(row['n'],6088)
            self.assertEqual(row['primary'],cells['success'])
            self.assertEqual(row['correct'],cells['correct_before_control']+cells['correct_at_or_after_control'])
            self.assertEqual(row['both'],cells['both'])
            self.assertEqual(results['pairs'][key]['n'],328)
            self.assertEqual(results['pairs'][key]['primary'],cells.get('pair',0))
            self.assertEqual(results['pairs'][key]['both'],cells.get('pair_both',0))
            self.assertEqual(results['overrun'][key]['n'],5108)
