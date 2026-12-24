"""Unit tests of harness.py with the fake block process (stub/fake_block.py, no model). Synthetic.

Run: python -I -B test_harness.py [-v]
Only the receipt test (ReceiptCheckTests) runs Codex code: live92.receipt from the private copy in src/ (built by
build_copy.py), in a subprocess under python -I -B; it is skipped when the copy is absent.
"""
import base64
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import harness as h  # noqa: E402

FAKE = HERE / 'stub' / 'fake_block.py'
SRC = Path(os.environ.get('LIVE61_SRC', str(HERE / 'src')))
BLOCKS = [dict(block='bx', session=h.pid('synthsess', 'x'),
               tasks=[dict(name='ta', windows=3, offset_ms=0), dict(name='tb', windows=2, offset_ms=20)])]
TMP = Path(tempfile.gettempdir()) / 'live61_test_tmp'
SCORE8 = Path(os.environ.get('LIVE61_SCORE8', str(HERE.parent / 'score8' / 'score8.py')))


def load_score8():
    spec = importlib.util.spec_from_file_location('score8_for_stream_tests', SCORE8)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def holder(tasks):
    return h.pack(dict(tasks=[dict(session=t['session'], task=t['task'], block=t['block']) for t in tasks]))


class Run:
    """One fake block run in a fresh directory, own receipts for the replies that passed the in-stream check."""

    def __init__(self, test, mode='ok', n=1, interrupt=None):
        TMP.mkdir(exist_ok=True)
        self.dir = Path(tempfile.mkdtemp(dir=TMP))
        test.addCleanup(shutil.rmtree, self.dir, True)
        self.tasks, self.schedule, _, self.plan = h.build_plan('tail', BLOCKS)
        cmd = [h.PY, '-I', '-B', str(FAKE), mode, str(n)]
        self.logs = h.run_live(self.dir, None, self.tasks, self.schedule, interrupt, {'bx': cmd}, BLOCKS)
        self.log = self.logs['bx']
        rows = {(x[2], x[3]): x[4] for x in self.schedule}
        bad = {(x['task'], x['window']) for x in self.log['harness']['nondelivery']}
        rec = []
        for ex in self.log['observed']['exchanges']:
            if ex['reply_b64'] is None or (ex['task'], ex['window']) in bad:
                continue
            rec.append(h.own_receipt(rows[ex['task'], ex['window']], base64.b64decode(ex['reply_b64']),
                                     ex['opened_ns'], ex['before_ns'], ex['after_ns']))
        self.receipts = b''.join(h.pack(r) for r in rec)

    def reconcile(self, plan_sha=None):
        return h.reconcile(self.plan, plan_sha or h.sha(self.plan), holder(self.tasks), self.dir, self.receipts)

    def nondelivery(self):
        return [(x['task'], x['window'], x['reason']) for x in self.log['harness']['nondelivery']]

    def stream(self):
        return h.stream_record(self.plan, holder(self.tasks), self.dir, self.receipts)


class InStreamCheckTests(unittest.TestCase):
    scope = ('s' * 24, 't' * 24, 2)

    def reply(self, **kw):
        return h.pack(dict(dict(session='s' * 24, task='t' * 24, window=2, answers=dict(ordered={}, background={})),
                           **kw))

    def test_good_line(self):
        self.assertIsNone(h.check_reply(self.reply(), self.scope))

    def test_cut_inside_line(self):
        r = self.reply()
        self.assertEqual(h.check_reply(r[:len(r) // 2], self.scope), 'no_final_lf')
        self.assertEqual(h.check_reply(r[:-1], self.scope), 'no_final_lf')
        self.assertEqual(h.check_reply(r[:-1] + b'\r\n', self.scope), 'no_final_lf')

    def test_invalid_json_and_content(self):
        self.assertEqual(h.check_reply(b'not json\n', self.scope), 'invalid_json')
        self.assertEqual(h.check_reply(b'\xff\n', self.scope), 'invalid_json')
        self.assertEqual(h.check_reply(self.reply(window=3), self.scope), 'unexpected_content')
        self.assertEqual(h.check_reply(self.reply(answers=dict(ordered={})), self.scope), 'unexpected_content')
        self.assertEqual(h.check_reply(b' ' + self.reply(), self.scope), 'non_canonical')


class StreamTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = h.REPLY_TIMEOUT_S, h.STOP_WAIT_S
        h.REPLY_TIMEOUT_S, h.STOP_WAIT_S = 1.0, 2.0

    @classmethod
    def tearDownClass(cls):
        h.REPLY_TIMEOUT_S, h.STOP_WAIT_S = cls.saved

    def test_complete_stream(self):
        r = Run(self)
        self.assertIsNone(r.log['harness']['broken'])
        rec = r.reconcile()
        self.assertEqual(rec['verdict'], 'complete')
        self.assertEqual(rec['blocks'][0]['signals'], [])
        self.assertEqual([t['receipts'] for t in rec['tasks']], [3, 2])

    def test_process_dies_inside_a_reply_line(self):
        r = Run(self, 'partial', 2)   # request 2 = window 1 of tb (opened 20 ms after ta)
        self.assertEqual(r.log['harness']['broken'], 'invalid_reply')
        nd = r.nondelivery()
        self.assertEqual(nd[0], ('tb', 1, 'invalid_reply:no_final_lf'))
        self.assertEqual(sorted(nd[1:]), sorted([('ta', 2, 'after_break'), ('ta', 3, 'after_break'),
                                                 ('tb', 2, 'after_break')]))
        self.assertTrue((r.dir / 'block_bx.json').exists())
        b = r.reconcile()['blocks'][0]
        self.assertTrue(b['broken'])
        self.assertEqual(b['returncode'], 3)
        self.assertIn('partial_reply_line', b['signals'])
        self.assertIn('exit_code_3', b['signals'])
        tasks = r.reconcile()['tasks']
        self.assertEqual([t['missing'] for t in tasks], [[2, 3], [1, 2]])

    def test_line_that_is_not_json(self):
        r = Run(self, 'garbage', 3)
        self.assertEqual(r.log['harness']['broken'], 'invalid_reply')
        self.assertIn(('ta', 2, 'invalid_reply:invalid_json'), r.nondelivery())
        rec = r.reconcile()
        self.assertEqual(rec['verdict'], 'incomplete')
        self.assertIn('missing_windows_on_stream', rec['blocks'][0]['signals'])

    def test_exit_without_reply_is_eof(self):
        r = Run(self, 'exit', 1)
        self.assertEqual(r.log['harness']['broken'], 'eof_from_process')
        self.assertIn('eof_before_last_window', r.reconcile()['blocks'][0]['signals'])

    def test_silent_process_times_out_and_is_stopped(self):
        r = Run(self, 'hang', 2)
        self.assertEqual(r.log['harness']['broken'], 'reply_timeout')
        self.assertNotEqual(r.log['observed']['returncode'], 0)   # killed in stop()
        self.assertTrue(r.reconcile()['blocks'][0]['broken'])

    def test_wrong_ready_line(self):
        r = Run(self, 'noready', 1)
        self.assertEqual(r.log['harness']['broken'], 'no_ready_line')
        self.assertEqual(r.log['observed']['exchanges'], [])
        self.assertEqual(len(r.nondelivery()), 5)
        self.assertIn('no_ready_line', r.reconcile()['blocks'][0]['signals'])

    def test_stderr_output_is_a_signal_even_with_every_receipt(self):
        r = Run(self, 'stderr', 2)
        rec = r.reconcile()
        self.assertEqual([t['missing'] for t in rec['tasks']], [[], []])
        self.assertEqual(rec['blocks'][0]['signals'], ['stderr_output'])
        self.assertEqual(rec['verdict'], 'incomplete')

    def test_kill_and_close_before_a_window(self):
        for mode in ('kill', 'close'):
            r = Run(self, interrupt=(mode, 'ta', 2, 'bx'))
            self.assertEqual([t['missing'] for t in r.reconcile()['tasks']], [[2, 3], [2]])
            self.assertTrue(r.reconcile()['blocks'][0]['broken'])

    def test_reconcile_reads_no_harness_flag(self):
        r = Run(self, 'partial', 2)
        before = r.reconcile()
        path = r.dir / 'block_bx.json'
        log = json.loads(path.read_bytes())
        del log['harness']
        path.write_bytes(h.pack(log))
        self.assertEqual(r.reconcile(), before)

    def test_block_without_log(self):
        r = Run(self)
        (r.dir / 'block_bx.json').unlink()
        rec = r.reconcile()
        self.assertEqual(rec['verdict'], 'incomplete')
        self.assertEqual(rec['blocks'][0]['signals'], ['no_log'])
        self.assertEqual([t['not_answered_on_stream'] for t in rec['tasks']], [[1, 2, 3], [1, 2]])

    def test_plan_bytes_must_match_the_registered_sum(self):
        r = Run(self)
        self.assertEqual(r.reconcile(plan_sha='0' * 64)['verdict'], 'plan_sha_mismatch')

    def test_receipt_lost_without_break(self):
        r = Run(self)
        lines = r.receipts.splitlines(keepends=True)
        r.receipts = b''.join(lines[:1] + lines[2:])
        rec = r.reconcile()
        self.assertFalse(rec['blocks'][0]['broken'])
        lost = [t['receipt_missing_after_reply'] for t in rec['tasks']]
        self.assertEqual(sum(map(len, lost)), 1)
        self.assertEqual(rec['verdict'], 'incomplete')

    def test_log_is_kept_when_the_process_cannot_start(self):
        TMP.mkdir(exist_ok=True)
        d = Path(tempfile.mkdtemp(dir=TMP))
        self.addCleanup(shutil.rmtree, d, True)
        tasks, schedule, _, plan = h.build_plan('tail', BLOCKS)
        out = {}
        with self.assertRaises(OSError):
            h.run_block('bx', [str(d / 'missing.exe')], [x for x in schedule if x[1] == 'bx'],
                        {'ta': 0, 'tb': 20 * h.MS}, None, d, out)
        log = json.loads((d / 'block_bx.json').read_bytes())
        self.assertEqual(log['harness']['exception'], 'FileNotFoundError')
        rec = h.reconcile(plan, h.sha(plan), holder(tasks), d, b'')
        self.assertIn('no_ready_line', rec['blocks'][0]['signals'])


class StreamRecordTests(unittest.TestCase):
    """stream.json of message 63 (score8-stream/1): written from observable signals only, and accepted by
    score8.read_stream, which recomputes every derived field (status, break, interruption)."""

    @classmethod
    def setUpClass(cls):
        cls.saved = h.REPLY_TIMEOUT_S, h.STOP_WAIT_S
        h.REPLY_TIMEOUT_S, h.STOP_WAIT_S = 1.0, 2.0
        cls.s8 = load_score8() if SCORE8.exists() else None

    @classmethod
    def tearDownClass(cls):
        h.REPLY_TIMEOUT_S, h.STOP_WAIT_S = cls.saved

    def check(self, r, rec=None):
        rec = rec or r.stream()
        if self.s8 is None:
            return rec
        blob = h.pack(rec)
        counts = {(t['session'], t['task']): t['windows'] for t in json.loads(r.plan)['tasks']}
        hold = {(t['session'], t['task']): dict(block=t['block']) for t in r.tasks}
        have = {(( x['session'], x['task']), x['window']) for x in map(json.loads, r.receipts.splitlines())}
        self.s8.read_stream(blob, h.sha(r.plan), counts, hold, have)   # raises Invalid on any inconsistency
        return rec

    def summary(self, rec):
        b = rec['blocks'][0]
        return (b['interruption'], b['break'], [(t['status'], t['first_missing']) for t in rec['tasks']])

    def test_complete(self):
        rec = self.check(Run(self))
        self.assertEqual(self.summary(rec), (None, False, [('complete', None), ('complete', None)]))
        self.assertEqual(rec['blocks'][0]['received_windows'], 5)

    def test_kill_is_an_interruption_of_the_estimator_close_is_a_channel_break(self):
        r = Run(self, interrupt=('kill', 'ta', 2, 'bx'))
        rec = self.check(r)
        sig = rec['blocks'][0]['signals']
        self.assertNotEqual(sig['returncode'], 0)
        self.assertTrue(sig['eof_before_last_window'])
        self.assertFalse(sig['consumer_closed_first'])
        self.assertEqual(self.summary(rec), ('estimator', True, [('break_confirmed', 2), ('break_confirmed', 2)]))
        r = Run(self, interrupt=('close', 'ta', 2, 'bx'))
        rec = self.check(r)
        sig = rec['blocks'][0]['signals']
        self.assertEqual((sig['returncode'], sig['eof_before_last_window'], sig['input_refused'],
                          sig['consumer_closed_first']), (0, False, False, True))
        self.assertEqual(self.summary(rec), ('channel', True, [('break_confirmed', 2), ('break_confirmed', 2)]))

    def test_reply_cut_inside_is_an_interruption_of_the_estimator(self):
        rec = self.check(Run(self, 'partial', 2))
        sig = rec['blocks'][0]['signals']
        self.assertEqual((sig['partial_reply_line'], sig['returncode']), (True, 3))
        self.assertEqual(self.summary(rec), ('estimator', True, [('break_confirmed', 2), ('break_confirmed', 1)]))

    def test_other_estimator_side_signals(self):
        for mode, n, flag, first in (('garbage', 3, 'invalid_reply_line', [2, 2]),
                                     ('exit', 1, 'eof_before_last_window', [1, 1]),
                                     ('hang', 2, 'reply_timeout', [2, 1])):
            with self.subTest(mode=mode):
                rec = self.check(Run(self, mode, n))
                self.assertTrue(rec['blocks'][0]['signals'][flag])
                self.assertEqual(rec['blocks'][0]['interruption'], 'estimator')
                self.assertEqual([t['first_missing'] for t in rec['tasks']], first)
        rec = self.check(Run(self, 'noready', 1))
        self.assertFalse(rec['blocks'][0]['signals']['ready_line_ok'])
        self.assertEqual(self.summary(rec), ('estimator', True, [('break_confirmed', 1), ('break_confirmed', 1)]))

    def test_stderr_output_alone_is_no_break(self):
        rec = self.check(Run(self, 'stderr', 2))
        self.assertGreater(rec['blocks'][0]['signals']['stderr_bytes'], 0)
        self.assertEqual(self.summary(rec), (None, False, [('complete', None), ('complete', None)]))

    def test_receipt_lost_without_break_is_single_missing(self):
        r = Run(self)
        lines = r.receipts.splitlines(keepends=True)
        r.receipts = b''.join(lines[:1] + lines[2:])
        rec = self.check(r)
        self.assertEqual(rec['blocks'][0]['interruption'], None)
        self.assertEqual(sorted(t['status'] for t in rec['tasks']), ['complete', 'single_missing'])

    def test_block_without_log_is_unknown(self):
        # F5 (V5, finding 3): no confirmed break; receipts of the block do not make the record inconsistent
        for keep in (False, True):
            with self.subTest(receipts_kept=keep):
                r = Run(self)
                (r.dir / 'block_bx.json').unlink()
                if not keep:
                    r.receipts = b''
                rec = self.check(r)
                self.assertEqual(rec['blocks'][0]['signals'], dict.fromkeys(h.STREAM_SIGNALS))
                self.assertEqual(self.summary(rec), ('unknown', False, [('unknown', None), ('unknown', None)]))

    def test_exit_code_after_a_complete_stream_is_no_break(self):
        # F5 (V5, finding 1): the estimator exits with code 1 after the last reply
        rec = self.check(Run(self, 'exit1end', 1))
        sig = rec['blocks'][0]['signals']
        self.assertEqual((sig['returncode'], sig['killed_at_stop']), (1, False))
        self.assertEqual(self.summary(rec), (None, False, [('complete', None), ('complete', None)]))

    def test_kill_at_stop_is_recorded_and_is_no_break(self):
        # F5 (V5, finding 1): the process ignores the end of its input and is killed by the consumer in stop()
        r = Run(self, 'linger', 1)
        self.assertTrue(r.log['observed']['killed_at_stop'])
        rec = self.check(r)
        sig = rec['blocks'][0]['signals']
        self.assertTrue(sig['killed_at_stop'])
        self.assertNotEqual(sig['returncode'], 0)
        self.assertEqual(self.summary(rec), (None, False, [('complete', None), ('complete', None)]))

    def test_close_then_exit_code_one_is_a_channel_break(self):
        # F5 (V5, finding 2): the consumer closes the input, the estimator then exits with code 1
        rec = self.check(Run(self, 'exit1end', 1, interrupt=('close', 'ta', 2, 'bx')))
        sig = rec['blocks'][0]['signals']
        self.assertEqual((sig['consumer_closed_first'], sig['returncode'], sig['input_refused']), (True, 1, False))
        self.assertEqual(self.summary(rec), ('channel', True, [('break_confirmed', 2), ('break_confirmed', 2)]))

    def test_stream_record_reads_no_harness_section(self):
        for interrupt in (('kill', 'ta', 2, 'bx'), ('close', 'ta', 2, 'bx')):
            r = Run(self, interrupt=interrupt)
            before = r.stream()
            path = r.dir / 'block_bx.json'
            log = json.loads(path.read_bytes())
            del log['harness']
            path.write_bytes(h.pack(log))
            self.assertEqual(r.stream(), before)

    def test_score8_refuses_a_record_that_does_not_follow_from_its_signals(self):
        if self.s8 is None:
            self.skipTest('score8.py absent')
        r = Run(self, interrupt=('close', 'ta', 2, 'bx'))
        rec = r.stream()
        rec['blocks'][0]['interruption'] = 'estimator'
        with self.assertRaises(self.s8.Invalid):
            self.check(r, rec)
        rec = r.stream()
        rec['tasks'][0]['status'] = 'single_missing'
        with self.assertRaises(self.s8.Invalid):
            self.check(r, rec)

    def test_process_that_cannot_start_is_an_interruption_of_the_estimator(self):
        TMP.mkdir(exist_ok=True)
        d = Path(tempfile.mkdtemp(dir=TMP))
        self.addCleanup(shutil.rmtree, d, True)
        tasks, schedule, _, plan = h.build_plan('tail', BLOCKS)
        with self.assertRaises(OSError):
            h.run_block('bx', [str(d / 'missing.exe')], [x for x in schedule if x[1] == 'bx'],
                        {'ta': 0, 'tb': 20 * h.MS}, None, d, {})
        rec = h.stream_record(plan, holder(tasks), d, b'')
        self.assertEqual((rec['blocks'][0]['signals']['returncode'], rec['blocks'][0]['interruption']),
                         (None, 'estimator'))


@unittest.skipUnless((SRC / 'copy1009228').exists(), 'private copy absent (run build_copy.py first)')
class ReceiptCheckTests(unittest.TestCase):
    def test_live92_receipt_rejects_an_answer_validated_refuses(self):
        r = Run(self, 'badprob', 2)
        self.assertIsNone(r.log['harness']['broken'])   # the line itself is well formed
        receipts, counts = h.make_receipts(r.dir, h.paths(SRC)['analysis'], r.logs, r.schedule)
        self.assertEqual((counts['checked'], counts['accepted'], counts['rejected']), (5, 4, 1))
        self.assertEqual(counts['own_equal_to_live92_receipt'], 4)
        self.assertIn(('tb', 1, 'receipt_rejected'), r.nondelivery())


if __name__ == '__main__':
    unittest.main()
