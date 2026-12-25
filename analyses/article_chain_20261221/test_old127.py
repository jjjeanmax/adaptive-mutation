"""Synthetic fixtures only. No campaign archives, labels or fitted heads."""
from hashlib import sha256
import unittest
from unittest.mock import patch
import old127 as a
from old127 import o, STEP, TICKS


def header(tick, events=None):
    return dict(session='s', task='t', tick=tick, events=events or [],
                sources=dict(http=True, auth=True, flow=True))


def message(tick, onset, delivered):
    return [header(tick, [dict(occurred_s=onset, received_s=delivered)]), {}]


class Dummy:
    def __init__(self):
        self.items = []

    def step(self, tick, events, frame, fresh, observed):
        self.items.append((tick, events, frame, fresh, observed))
        return [fresh, 1, 6]


class Tests(unittest.TestCase):
    def test_delivery_age(self):
        args, last = a.request(message(7, .15, .34), 1, -1)
        self.assertTrue(args[-1])
        self.assertFalse(a.request([header(8), {}], 1, last)[0][-1])
        self.assertFalse(a.request(message(7, .149, .34), 1, -1)[0][-1])
        self.assertFalse(a.request([header(4), {}], 6, -1)[0][-1])

    def test_late_event_cannot_refresh_clock(self):
        args, last = a.request(message(7, .10, .34), 1, .27)
        self.assertTrue(args[-1])
        self.assertEqual(last, .27)
        self.assertRaisesRegex(ValueError, 'causal', a.request, message(7, .20, .35), 1, -1)

    def test_lost_source(self):
        row = header(8)
        row['sources']['http'] = False
        args, last = a.request([row, {}], 1, .34)
        self.assertFalse(args[-1])
        self.assertEqual(last, -1)

    def setUp(self):
        self.messages = [[header(i), {'index': i}] for i in TICKS]
        rows = [[0, 3, 5, 6, 2, 6] for _ in TICKS]
        base_cost = [STEP+10] + [10]*(len(TICKS)-1)
        h = sha256()
        for i, msg, row in zip(TICKS, self.messages, rows, strict=True):
            h.update(o.pack(msg))
            h.update(o.pack(['s', 't', i, *row]))
        self.base = [h.hexdigest(), o.encode(rows), o.encode(base_cost)]

    def generate(self):
        engine = Dummy()
        baseline, _ = a.s.reconstruct(self.base, self.messages)
        with patch.object(a.time, 'perf_counter_ns', side_effect=range(0, 100000, 30)):
            item = a.process(self.messages, baseline, engine)
        return item, engine

    def test_isolation_and_queue(self):
        saved, engine = self.generate()
        series, times, extra = a.reconstruct(self.messages, self.base, saved)
        self.assertEqual(engine.items, [(t, [], {'index': t}, 2, False) for t in TICKS])
        self.assertEqual(extra, [30]*len(TICKS))
        self.assertEqual(times[:2], [STEP+40, 40])
        self.assertEqual(series[1], (5*STEP, 5*STEP+80, [0, 3, 5, 6, 2, 6, 2, 1, 6]))
        self.assertEqual(series[2][1], 6*STEP+40)

    def test_modified_clock(self):
        saved, _ = self.generate()
        saved[2] = o.encode([31]*len(TICKS))
        self.assertRaisesRegex(ValueError, 'seal', a.unpack, saved)

    def test_bad_output(self):
        saved, _ = self.generate()
        codes, times = a.unpack(saved)
        codes[0][0] = True
        self.assertRaisesRegex(ValueError, 'boundary codes', a.unpack, a.seal(saved[0], codes, times))
        codes[0][0] = 3
        self.assertRaisesRegex(ValueError, 'decision drift', a.reconstruct,
                               self.messages, self.base, a.seal(saved[0], codes, times))
        times[0] = 0
        self.assertRaisesRegex(ValueError, 'duration', a.unpack, a.seal(saved[0], codes, times))

    def test_time_denominator(self):
        self.assertRaisesRegex(ValueError, 'coverage', a.stats, [4]*25703)
        self.assertEqual(a.stats([2, 4]*12852)['median'], [2, 4])

    def test_boundary_integration(self):
        from phase_boundary import Boundary, NAMES
        self.assertEqual(tuple(NAMES), a.ADDED)
        messages = [message(i, i/20-.020, i/20-.010) for i in TICKS]
        for i, (_, frame) in zip(TICKS, messages, strict=True):
            frame.update(until=i*STEP-10_000_000, parts=[None, None])
        baseline, _ = a.s.reconstruct(self.base, self.messages)
        engine = Boundary()
        values, _ = a.unpack(a.process(messages, baseline, engine))
        self.assertTrue(engine.valid)
        self.assertEqual(values, [[2, 2, 2]]*len(TICKS))

    def test_synthetic_replay(self):
        records = [dict(scenario=i//12, family=i//2, mode=('static', 'mutated')[i%2],
                        run_id=i, truth=[dict(time_s=0, state=2)]) for i in range(72)]
        meta = dict(previous='prev', archive='synthetic')
        saved, _ = self.generate()
        with (patch.object(a, 'source', return_value=([self.base]*72, meta)),
              patch.object(a, 'load', return_value=[saved]*72),
              patch.object(a.o.earlier, 'read', return_value=records),
              patch.object(a.o.earlier, 'verify', return_value={}),
              patch.object(a.o, 'streams', return_value=[self.messages]*72),
              patch.object(a.z, 'read', return_value={'trace': 'prev'}),
              patch.object(a, 'sha', return_value='synthetic')):
            doc = a.evaluate(None, 'synthetic')
        self.assertEqual(doc['processing_ns']['n'], 25704)
        main = doc['results']['boundary']
        self.assertEqual(main['application']['total'], {'correct': 25560, 'absent': 72})
        self.assertEqual(main['families_vs_fresh']['both_tied'], 36)
        self.assertEqual(doc['results']['pause_only']['new_alarms_vs_fresh'], 0)
        self.assertEqual(doc['results']['expiry_only']['application']['total'],
                         {'uncertain': 25560, 'absent': 72})
