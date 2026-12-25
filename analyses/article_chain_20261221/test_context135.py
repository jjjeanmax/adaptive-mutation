"""Offline checks for the event-time replay. No raw archive or network required."""
from collections import Counter
from pathlib import Path
import random
import unittest
from unittest.mock import patch

import measure135 as m
import prepare135 as p
import score135 as s


def event(t, **changes):
    return dict(dict(source='http', received_s=t, target='service', path='item',
                     method='GET', status=200, bytes=8), **changes)


def record(*events):
    return dict(observation_end_s=1, events=events)


class Causality(unittest.TestCase):
    def test_development_families_must_be_disjoint(self):
        rows = [dict(split=name, family=(name, i//2))
                for name in ('train', 'validation', 'test') for i in range(36)]
        with patch.object(p.ref, 'runs', return_value=rows):
            self.assertEqual(p.partition(None, 'test'), rows[-36:])
            rows[-1]['family'] = rows[-2]['family'] = rows[0]['family']
            with self.assertRaises(ValueError):
                p.partition(None, 'train')

    def test_prepare_uses_development_only(self):
        parts = []
        with patch.object(p, 'partition', side_effect=lambda _, x: parts.append(x) or [x]), \
                patch.object(p, 'train', return_value=({}, {})) as fit, \
                patch.object(p, 'calibrate', return_value=[]) as tune:
            p.prepare(None)
        self.assertEqual(parts, ['train', 'validation'])
        fit.assert_called_once_with(['train'])
        tune.assert_called_once_with(['validation'], {})

    def test_replay_does_not_need_reference_or_future(self):
        spec = p.read(p.MODEL)
        model = p.load(spec)
        cuts = tuple(v['cutoff'] for v in spec['validation'])
        row = record(event(.11), event(.10, target='peer'), event(1), event(.12, source='flow'))
        self.assertEqual([i for _, i, _ in p.events(row)], [1, 0])
        def capture(row):
            return m.run(row, 'clean', random.Random(1), model, cuts)
        with patch.object(p, 'targets', side_effect=AssertionError):
            first = capture(row)
            renamed = record(event(.11, target='other', path='a', latency_ms=200, bytes=500),
                             event(.10, target='second', path='b', occurred_s=.04))
            renamed.update(truth=None, clients=None, profile=None)
            self.assertEqual(first[0], capture(renamed)[0])
            longer = capture(record(*row['events'], event(.13, method='POST')))
            self.assertEqual(m.decoded(first)[1], m.decoded(longer)[1][:2])

    def test_serial_clock_and_integrity(self):
        row = record(event(.1), event(.100001))
        spec = p.read(p.MODEL)
        with patch.object(m.time, 'perf_counter_ns', side_effect=[10, 2010, 3010, 6010]):
            tape = m.run(row, 'clean', None, p.load(spec), (0,)*6)
        ready = s.times(row, tape, 'clean', None)
        self.assertEqual(ready[0][0], s.clock(.1)+2000*s.UNIT)
        self.assertEqual(ready[1][0], s.clock(.1)+5000*s.UNIT)
        with self.assertRaises(ValueError):
            s.times(record(event(.1), event(.100001, status=404)), tape, 'clean', None)
        costs, guesses = m.decoded(tape)
        costs[0] += 1
        with self.assertRaises(ValueError):
            m.decoded([tape[0], m.coded([costs, guesses]), tape[2]])

    def test_ambiguous_line_keeps_phase_and_strict_bounds(self):
        row = record(event(.10), event(.11), event(.30), event(.90))
        row['clients'] = [dict(time_s=t, actor=a, status=200) for t, a in
                          ((.12, 'legit'), (.13, 'agent'), (.61, 'legit'), (1.01, 'agent'))]
        row['truth'] = [dict(time_s=t, state=q) for t, q in ((0, 0), (.11, 3), (.15, 5))]
        labels, ends, intervals = s.truth(row)
        self.assertEqual(labels, {0:(None, 0), 1:(None, 3), 2:(0, 5), 3:(1, 5)})
        self.assertEqual(intervals, {0:0, 1:1, 2:2, 3:2})
        self.assertEqual(ends[0], (s.clock(.11), None))
        self.assertEqual(ends[2], (s.clock(.55), s.clock(.61)))
        self.assertEqual(ends[3], (s.clock(1), s.clock(1.01)))

    def test_exact_deadlines_and_errors(self):
        end = s.DUE
        client = end - 2*s.EXTRA
        def score(t, c=client, answer=(3, 990000)):
            return s.score_one(3, 6, answer, t, end, c)
        self.assertEqual(score(client-s.EXTRA-1), 'early_plus1')
        self.assertEqual(score(client-s.EXTRA), 'early')
        self.assertEqual(score(client-1), 'early')
        self.assertEqual(score(client), 'after_return')
        self.assertEqual(score(end-1, None), 'unverified_return')
        self.assertEqual(score(end, end+1), 'late')
        self.assertEqual(score(end, answer=(4, 990000)), 'wrong')
        self.assertEqual(score(end, answer=(6, -1)), 'uncertain')
        self.assertEqual(score(None, answer=None), 'lost')
        self.assertNotIn('at_client', s.tag('unverified_return'))

    def test_pairing_respects_intervals_signature_and_order(self):
        row = record(event(.1), event(.2), event(.3), event(.4), event(.5, bytes=9),
                     event(.6, path='other'), event(.7), event(.8), event(.9))
        labels = {0:(0,0), 1:(1,3), 2:(0,3), 3:(1,3), 4:(0,3), 5:(0,3),
                  6:(0,3), 7:(None,3), 8:(1,3)}
        intervals = {0:0, 1:1, 2:2, 3:2, 4:2, 5:2, 6:2, 7:2, 8:2}
        pairs = s.matches(row, labels, intervals)
        self.assertEqual(pairs, {'0_3':[(0,1)], '0_5':[], '3_3':[(2,3),(6,8)], '5_5':[]})

    def test_no_pass_on_empty_or_excess_errors(self):
        self.assertFalse(s.gates(Counter())['pass_return'])
        self.assertTrue(s.gates(Counter(early=16,wrong=1,lost=3))['pass_return'])
        self.assertFalse(s.gates(Counter(early=16,wrong=2,lost=2))['pass_return'])
        x = s.gates(Counter(early=15,after_return=1,lost=4))
        self.assertFalse(x['pass_return'])
        self.assertTrue(x['pass_phase'])


class FrozenReplay(unittest.TestCase):
    def test_development_model(self):
        spec = p.read(p.MODEL)
        self.assertEqual(p.digest(p.HERE/'context135.json'), m.PIN)
        self.assertEqual(spec['files'], p.pins())
        self.assertEqual(spec['train'], dict(line=24434, phase=24706))
        self.assertEqual([x['cutoff'] for x in spec['validation']],
                         [850000, 520000, 630000, 790000, 760000, 930000])
        for n, head in zip(p.N, spec['validation'], strict=True):
            self.assertEqual(len(head['counts']), n)
            for total, right, wrong in head['counts']:
                self.assertGreater(total, 0)
                self.assertLessEqual(20*wrong, total)
                self.assertLessEqual(right+wrong, total)

    def test_all_sealed_predictions(self):
        self.assertEqual(p.digest(p.HERE/'pins135.json'),
                         '2166e3ddfaf6739344e96ceab1e89540cc26a0ab1d03c6b514b5f81cb81f1f71')
        pins = p.read('pins135')
        for part in m.SETS:
            for mode in m.MODES:
                stem = m.name(part,mode)
                name = stem+'_trace.json'
                self.assertEqual(p.digest(p.HERE/name), pins.pop(name))
                tape = p.read(stem+'_trace')
                out = p.read(stem+'_result')
                self.assertEqual(out['sha256'], p.digest(p.HERE/name))
                meta = tape['meta']
                self.assertEqual((meta['part'],meta['mode'],meta['model']), (part,mode,m.PIN))
                self.assertEqual(meta['capture'], p.digest(Path(m.__file__)))
                self.assertEqual(meta['loader'], p.digest(p.HERE/'phase_archive82.py'))
                self.assertEqual(meta['columns'], p.read(p.MODEL)['columns'])
                self.assertEqual(len(tape['runs']), out['population']['runs'])
                count = 0
                for entry in tape['runs']:
                    costs, responses = m.decoded(entry)
                    self.assertEqual(len(costs), len(responses))
                    self.assertGreater(min(costs), 0)
                    self.assertTrue(all(len(v)==6 for v in responses))
                    count += len(costs)
                self.assertEqual(count, out['population']['seen_http'])
        self.assertFalse(pins)

    def test_denominators_calibration_and_profile_totals(self):
        for part, runs, direct, ambiguous in [('r04',72,27857,168), ('test',36,24669,314),
                                              ('r06',216,170636,1950)]:
            for mode in m.MODES:
                out = p.read(m.name(part,mode)+'_result')
                self.assertFalse(out['accepted'])
                pop = out['population']
                self.assertEqual((pop['direct'],pop['unknown_reference']), (direct,ambiguous))
                self.assertEqual(len(out['by_run']), runs)
                by_run = Counter()
                for row in out['by_run']:
                    by_run.update(row['counts'])
                for name, total in out['totals'].items():
                    counts = Counter(total)
                    line = name.endswith('_line')
                    n = direct-ambiguous if line else direct
                    self.assertEqual(counts.total(), n)
                    self.assertEqual(by_run[name+'/n'], n)
                    self.assertEqual(by_run[name+'/wrong'], counts['wrong'])
                    self.assertEqual(by_run[name+'/early'], counts['early']+counts['early_plus1'])
                    if not line:
                        self.assertEqual(counts['lost'], pop.get('lost_direct', 0))
                    sub = Counter()
                    for key, check in out['checks'].items():
                        if key.split('/')[1] == name:
                            group = Counter(out['groups'].get(key, {}))
                            self.assertEqual(check, s.gates(group))
                            sub.update(group)
                    self.assertEqual(sub, counts)
                    cal = Counter()
                    for key, values in out['calibration'].items():
                        if key.split('/')[0] == name:
                            cal.update(values)
                    self.assertEqual(cal['n'], n-counts['lost']-counts['uncertain'])
                    self.assertEqual(cal['correct'], cal['n']-counts['wrong'])

    def test_r06_matched_readings(self):
        cases = [('clean',[4,5,3,6],[22,6,17,4],3), ('single',[4,2,3,5],[20,4,16,3],2),
                 ('bursts',[5,4,1,6],[20,5,13,4],4)]
        for mode, control, line, both in cases:
            out = p.read(m.name('r06',mode)+'_result')
            def vector(key, field='at_client'):
                return [out['paired'][q+'/'+key].get(field,0) for q in s.PAIR_TYPES]
            self.assertEqual(vector('action_line'), [0]*4)
            self.assertEqual(vector('order_line'), control)
            self.assertEqual(vector('context_line'), line)
            self.assertEqual(vector('context_phase'), [both,0,0,0])
            self.assertEqual(vector('context_joint'), [both,0,0,0])
            for method in p.CONTROLS:
                for axis in ('line','phase','joint'):
                    self.assertEqual(vector(method+'_'+axis,'n'), [26,7,25,8])
                    self.assertEqual(vector(method+'_'+axis,'plus1'), [0]*4)
                for field in ('correct','at_phase','at_client'):
                    for x, y, z in zip(*(vector(method+'_'+h,field)
                                         for h in ('line','phase','joint')), strict=True):
                        self.assertLessEqual(z, min(x,y))
