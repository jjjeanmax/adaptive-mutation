"""Transport tests only. No labels are presented to either frozen predictor."""
import io
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live92 as live
from live92 import Block, CUT, MODELS, digest, key, pack, parse, receipt, sample
from phase_replay.blind_timing import receiver


def verify_score8(path):
    """Optional offline compatibility check of the reviewed f49b009 program."""
    live.require(digest(path.read_bytes()) ==
                 'c15866a8147899b332c7a2622f018339b959031bf3e2cf576b9f3df768a429d6')
    scorer = runpy.run_path(str(path))
    summary = {}

    def cross_check(plan, answers, receipts):
        counts = scorer['read_plan'](plan)
        rows, _ = scorer['read_answers'](answers, digest(plan), counts)
        clock, _, records, mismatch, invalid, n = scorer['derive'](receipts, plan, answers, rows)
        # score8's in-memory clock is never written to a receiver data set.
        _, found = receiver(clock, rows, digest(plan), digest(answers))
        live.require(n == 12 and len(records) == len(found) == 24 and not mismatch and not invalid)
        damaged = [parse(x) for x in receipts.splitlines()]
        damaged[0]['fingerprints']['ordered'] = '0' * 64
        bad = b''.join(map(pack, damaged))
        _, _, remaining, excluded, integrity, _ = scorer['derive'](bad, plan, answers, rows)
        live.require(len(remaining) == 23 and len(excluded) == 1 and not integrity)
        summary.update(rows=n, verified=len(found), mismatches=len(mismatch),
                       flagged_in_negative_control=len(excluded))

    result = live.check_sample(cross_check)
    return dict(result, score8_fixture=summary)


class StreamTests(unittest.TestCase):
    def test_isolated_process_matches_frozen_batch_on_the_same_bytes(self):
        result = live.check_sample()
        self.assertEqual((result['origins'], result['windows'], result['matching_rows'],
                          result['matching_fingerprints']), (2, 12, 12, 24))
        self.assertEqual(len(result['exchange_ns']), 12)
        self.assertTrue(all(v >= 0 for v in result['exchange_ns'] + result['receipt_lag_ns']))
        self.assertTrue(all(v > 0 for v in result['error_ns']))

    def test_interleaving_and_source_recovery_are_local(self):
        rows = list(sample())
        block = Block()
        answers = [block.answer(pack(r)) for r in rows]
        for offset in (0, 1):
            separate = Block()
            self.assertEqual([separate.answer(pack(r)) for r in rows[offset::2]], answers[offset::2])
        for model in MODELS:
            reasons = [parse(b)['answers'][model]['reason'] for b in answers]
            self.assertEqual(reasons[2:10:2], ['missing_source'] + ['recovering'] * 3)
            self.assertNotIn(reasons[10], ('missing_source', 'recovering'))
            self.assertEqual(reasons[5], 'empty_window')
            self.assertFalse({'recovering', 'missing_source'}.intersection(reasons[1::2]))

    def test_same_task_in_distinct_sessions(self):
        a = next(sample())
        b = dict(a, session='z'*24, events=[])
        block = Block()
        block.answer(pack(a))
        self.assertEqual(block.answer(pack(b)), Block().answer(pack(b)))

    def test_missing_repeated_or_malformed_window_is_rejected(self):
        row = next(sample())
        block = Block()
        for w in (0, True, 2, 3.0):
            with self.assertRaises(ValueError):
                block.answer(pack(dict(row, window=w)))
        block.answer(pack(row))
        with self.assertRaises(ValueError):
            block.answer(pack(row))

    def test_closed_right_boundary_future_and_hidden_source(self):
        row = next(sample())
        event = row['events'][0]
        block = Block()
        for bad in (dict(row, events=[dict(event, received_ns=CUT)]),
                    dict(row, events=[dict(event, occurred_ns=1)]),
                    dict(row, sources=dict(row['sources'], http=False)),
                    dict(row, events=list(reversed(row['events'])))):
            with self.assertRaises(ValueError):
                block.answer(pack(bad))
        block.answer(pack(row))
        with self.assertRaises(ValueError):
            block.answer(pack(dict(row, window=2, events=[dict(event, received_ns=CUT-1)])))
        block.answer(pack(dict(row, window=2, events=[dict(event, received_ns=CUT)])))

    def test_framing_and_unexpected_fields(self):
        row = next(sample())
        wire = pack(row)
        block = Block()
        for bad in (wire[:-1], wire+wire, wire[:-1]+b'\r\n', b'{"window":1,'+wire[1:],
                    pack(dict(row, role='control')), pack(dict(row, phase=3)),
                    pack(dict(row, events=[dict(row['events'][0], task=row['task'])]))):
            with self.assertRaises(ValueError):
                block.answer(bad)

    def test_no_reply_after_a_broken_line(self):
        wire = pack(next(sample()))
        out = io.BytesIO()
        with self.assertRaises(ValueError):
            live.serve(io.BytesIO(wire + wire + wire), out)
        greeting, first = out.getvalue().splitlines()
        self.assertEqual(parse(greeting), {'ready': live.PIN})
        self.assertEqual(parse(first)['window'], 1)

    def test_different_manifest_refuses_to_start(self):
        with patch.object(live, 'PIN', '0'*64), self.assertRaises(ValueError):
            Block()


class ReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.row = next(sample())
        cls.reply = Block().answer(pack(cls.row))

    def test_origins_subtract_per_task_with_integer_units(self):
        for start in (12, 2**53 + 7):
            rec = receipt(self.row, self.reply, start, start+CUT+1, start+CUT+8, 3)
            self.assertEqual((rec['before_ns'], rec['after_ns'], rec['resolution_ns']), (CUT+1, CUT+8, 3))
            self.assertEqual(key(rec), key(self.row))
            self.assertEqual(rec['row_sha256'], digest(self.reply))
            self.assertEqual(set(rec['fingerprints']), set(MODELS))

    def test_bounds_and_clock_resolution(self):
        for times in ((0, CUT, CUT-1, 1), (1, CUT, CUT+1, 1), (0, CUT, CUT, 0),
                      (-1, CUT, CUT, 1), (0, CUT, CUT, True), (0, CUT, float(CUT), 1)):
            with self.assertRaises(ValueError):
                receipt(self.row, self.reply, *times)
        with self.assertRaises(ValueError):
            live.exchange(None, self.row, live.time.monotonic_ns()+CUT)

    def test_only_the_expected_complete_canonical_reply_is_accepted(self):
        good = parse(self.reply)
        bad = [dict(good, session='z'*24), dict(good, task='b'*24), dict(good, window=2),
               dict(good, window=True), dict(good, answers={}), dict(good, state=0)]
        for reply in [pack(r) for r in bad] + [b' ' + self.reply, b'']:
            with self.assertRaises(ValueError):
                receipt(self.row, reply, 0, CUT, CUT+1, 1)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--score8':
        sys.stdout.buffer.write(pack(verify_score8(Path(sys.argv[2]))))
    else:
        unittest.main()
