"""Causal selection, gap handling and independent numerical replay checks."""
from itertools import product
from random import Random
import unittest

import score111 as s
from verify111 import restore
from live111 import Combined, pack, parse, receiver, MODES, RULES
from choose111 import select
from phase_settle import CollectionEvidence, CollectionMonitor
from phase_recheck import Recheck
from phase_corroboration import Corroboration
from phase_access import Support
from phase_history import Evidence
from phase_early import Early
from phase_monitor import STEP, ALL
from test_corroboration106 import KEY, TICKS, stream_row, convert


def run(seq):
    early = Early('both')
    checks = [Evidence('sustained'), Support('access'), Corroboration('repeated'), Recheck('confirm')]
    filters = {m: CollectionEvidence(m) for m in MODES}
    seen = {m: {} for m in MODES}
    log = []
    for i, (x, y, p) in enumerate(seq):
        flags = dict(final=i == len(seq)-1, available=True)
        args = KEY, i+4, x, y, p
        log.append([0]*3+[x,y]+[0]*17+[p])
        base = early.update(*args, **flags) if p >= 0 else early.update(KEY,i+4,x,y,0,**flags)
        for obj in checks:
            base = obj.apply(*args, base, **flags)
        for mode, obj in filters.items():
            for request, q, _ in obj.apply(*args, base, **flags):
                if request in seen[mode]:
                    raise AssertionError('duplicate')
                seen[mode][request] = i, q
    for m in MODES:
        if len(seen[m]) != len(seq) or filters[m].entries:
            raise AssertionError('incomplete')
        for i in range(len(seq)):
            if seen[m][i+4] != select(log, i, m):
                raise AssertionError((seq, m, i, seen[m][i+4], select(log, i, m)))


class Checks(unittest.TestCase):
    def test_prefixes(self):
        symbols = [(4,4,0),(6,6,-1),(6,6,500000),(6,5,500000),(0,6,49999),
                   (0,6,50000),(0,0,50000),(5,5,520000),(5,6,800000),(4,6,500000)]
        for size in (1,2,3):
            for seq in product(symbols, repeat=size):
                run(seq)

    def test_long_histories(self):
        rng = Random(111)
        for _ in range(80):
            run([(rng.randrange(7),rng.randrange(7),rng.randrange(1000001))
                 for k in range(100)])

    def test_gap_and_distinct_scopes(self):
        evidence = CollectionEvidence('watch5')
        for j in ('a', 'b', 'c', 'd'):
            evidence.apply(j, 4, 6, 6, 50000, [], available=True, final=False)
            evidence.apply(j, 5, 6, 6, -1 if j in 'ab' else 50000, [],
                           available=j != 'a', final=False)
        for j in ('a', 'b', 'c', 'd'):
            reply = evidence.apply(j, 6, 0, 0 if j == 'c' else 6, 50000,
                                   [(5,0,'observed')], available=True, final=True)
            self.assertEqual(reply[0][1], 6 if j == 'd' else 0)
        self.assertFalse(evidence.entries)

    def test_needs_explicit_signal_and_two_high_scores(self):
        for x, y, p, why, want in ((6,6,700000,'uncertain',6), (0,5,800000,'uncertain',6),
                                  (6,5,499999,'uncertain',6), (6,5,500000,'uncertain',5),
                                  (6,5,500000,'competing',6), (6,5,500000,'no_followup',6)):
            obj = CollectionEvidence('watch5')
            obj.apply(KEY,4,4,4,0,[],available=True,final=False)
            obj.apply(KEY,5,6,6,500000,[],available=True,final=False)
            out = obj.apply(KEY,6,x,y,p,[(4,6,why),(5,6,'uncertain')],available=True,final=True)
            self.assertEqual([r[1] for r in out], [want,6])

    def test_same_wire_as_separate_monitors(self):
        worker = Combined()
        monitors = {m: CollectionMonitor(m) for m in MODES}
        targets = {m: receiver(m) for m in RULES}
        for tick in TICKS:
            for job in 'ab':
                r = stream_row(tick,job)
                got = parse(pack(worker.update(parse(pack(r)))))
                self.assertEqual(set(got['responses']), set(RULES))
                for m, obj in monitors.items():
                    target = obj.update(convert(r))
                    self.assertEqual(target['responses'], got['responses'][m])
                    self.assertEqual(target['source'], got['source'])
                for mode, obj in targets.items():
                    msg = dict(target, mode=mode, responses=got['responses'][mode])
                    view = obj.receive(msg, tick*STEP+2)
                    if msg['final']:
                        self.assertEqual(view.possible, ALL)
        for m in MODES:
            self.assertFalse(worker.filters[m].entries or monitors[m].collection.entries)

    def test_restored_delivery(self):
        events = [dict(received_s=i/5000, seq=i) for i in range(220)]
        for m, other in zip(s.b.CONDITIONS, ('sporadic', 'markov'), strict=True):
            actual = restore(events,m,Random(1112026),Random(1112027))
            expected = s.b.perturb(events,other,Random(1112026),Random(1112027))
            self.assertEqual(actual, expected)
        with self.assertRaises(ValueError):
            restore([], 'undefined', None, None)

    def test_retime_uses_answer_batch_and_not_request_batch(self):
        rows = [(200000000,325000000,4,2,4)]
        self.assertEqual(s.retime(rows, [220000000,275000000,305000000], 'parsed')[0][1], 305000000)
        self.assertEqual(s.retime(rows, [], 'delay5')[0][1], 330000000)

    def test_check_pins(self):
        rows = [[1,2,6,6,0,-1] for _ in range(477)]
        with self.assertRaises(ValueError):
            s.replay(rows, {})
        with self.assertRaises(ValueError):
            s.replay(rows, {m: '0'*64 for m in RULES})

    def test_invalid_inputs(self):
        obj = CollectionEvidence('settle5')
        for bad in (False, 1.0, -2, 1000001):
            with self.assertRaises(ValueError):
                obj.apply(KEY,4,6,6,bad,[],available=True,final=False)
        with self.assertRaises(ValueError):
            CollectionEvidence('invented')
        with self.assertRaises(ValueError):
            select([],0,'invented')
        obj.apply(KEY,4,6,6,0,[],available=True,final=False)
        with self.assertRaises(ValueError):
            obj.apply(KEY,6,6,6,0,[],available=True,final=True)
