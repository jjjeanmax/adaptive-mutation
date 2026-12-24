"""Tests of Codex message 63: the registered stream reconciliation (stream.json, score8-stream/1) and the two
confirmed late_receipt choices. Synthetic.

Run: python -I -B test_stream63.py   (temporary copies are made inside this directory and removed)
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXAMPLES = HERE / 'examples'
S63 = ['s63_close_rc1_w3', 's63_close_w10', 's63_close_w3', 's63_exit_after_complete', 's63_kill_w3',
       's63_nolog_b2', 's63_receipt_dropped', 's63_stub_partial_w3', 's63_tail_only']
MS = 1_000_000
CUT = 200 * MS
sys.path.insert(0, str(HERE))
import score8 as s8  # noqa: E402
sys.path.remove(str(HERE))


def run(d, *extra):
    out = subprocess.run([sys.executable, '-I', str(HERE / 'score8.py'), 'score', str(d), *extra],
                         capture_output=True)
    return out.returncode, json.loads(out.stdout.decode('ascii')), out.stdout


def strip(rep):
    """What stream.json may change: the block stream; per cell conclusion, open, stream_lost and stream_unknown."""
    rep = json.loads(json.dumps(rep))
    rep.pop('stream', None)
    for c in rep['conditions'].values():
        for m in c['models'].values():
            for v in m['cells'].values():
                for f in ('conclusion', 'open', 'stream_lost', 'stream_unknown'):
                    v.pop(f, None)
    return rep


class Copy:
    """A temporary copy of an example inside this directory."""

    def __init__(self, test, name):
        self.dir = Path(tempfile.mkdtemp(dir=HERE, prefix='tmp_s63_'))
        test.addCleanup(shutil.rmtree, self.dir, True)
        shutil.copytree(EXAMPLES / name, self.dir, dirs_exist_ok=True)

    def registered(self):
        return json.loads((self.dir / 'registered.json').read_bytes())

    def register(self, **changes):
        reg = dict(self.registered(), **changes)
        reg = {k: v for k, v in reg.items() if v is not None}
        (self.dir / 'registered.json').write_bytes(s8.pack(reg))

    def drop_stream(self):
        (self.dir / 'stream.json').unlink()
        self.register(stream_sha256=None)

    def stream(self):
        return json.loads((self.dir / 'stream.json').read_bytes())

    def put_stream(self, value):
        blob = s8.pack(value)
        (self.dir / 'stream.json').write_bytes(blob)
        self.register(stream_sha256=s8.sha(blob))


class StreamExamples(unittest.TestCase):
    """examples/s63_*: expected_stream.json written by hand (S63_README.md, hand_stream.py) before the first run."""

    def test_examples_are_the_listed_ones(self):
        self.assertEqual(sorted(p.name for p in EXAMPLES.glob('s63_*') if p.is_dir()), S63)

    def test_every_stream_example_matches_the_hand_derivation(self):
        for name in S63:
            with self.subTest(case=name):
                want = json.loads((EXAMPLES / name / 'expected_stream.json').read_bytes())
                code, got, _ = run(EXAMPLES / name, '--live')
                self.assertEqual(code, 0, got)
                self.assertEqual(got['stream'], want['stream'])
                cells = {m: {q: {f: v[f] for f in ('n', 'timely_lower', 'timely_upper', 'excluded', 'status',
                                                   'conclusion', 'open', 'stream_lost', 'stream_unknown')}
                             for q, v in got['conditions']['u1']['models'][m]['cells'].items()}
                         for m in s8.MODELS}
                self.assertEqual(cells, want['cells'])

    def test_without_stream_the_old_conclusions_and_every_other_field_unchanged(self):
        for name in S63:
            with self.subTest(case=name):
                want = json.loads((EXAMPLES / name / 'expected_stream.json').read_bytes())
                _, live, _ = run(EXAMPLES / name, '--consumer')
                c = Copy(self, name)
                c.drop_stream()
                code, old, _ = run(c.dir, '--consumer')
                self.assertEqual(code, 0, old)
                self.assertNotIn('stream', old)
                got = {m: {q: dict(conclusion=v['conclusion'], open=v['open'])
                           for q, v in old['conditions']['u1']['models'][m]['cells'].items()} for m in s8.MODELS}
                self.assertEqual(got, want['without_stream'])
                self.assertTrue(all('stream_lost' not in v and 'stream_unknown' not in v
                                    for m in old['conditions']['u1']['models'].values() for v in m['cells'].values()))
                self.assertEqual(strip(live), strip(old))

    def test_original_numerators_and_denominators_are_kept(self):
        # message 63: the cell stays open with its counts with non-delivery (here fail 0/3 and met_counts 11/12)
        _, rep, _ = run(EXAMPLES / 's63_kill_w3')
        q1 = rep['conditions']['u1']['models']['ordered']['cells']['1']
        self.assertEqual((q1['n'], q1['timely_lower'], q1['status'], q1['conclusion']), (3, 0, 'fail', 'open'))
        v = rep['stream']['violations'][0]
        self.assertEqual([(x['model'], x['n'], x['timely_lower'], x['status']) for x in v['cells']],
                         [('ordered', 3, 0, 'fail'), ('background', 3, 0, 'fail')])
        _, rep, _ = run(EXAMPLES / 's63_close_w10')
        q0 = rep['conditions']['u1']['models']['ordered']['cells']['0']
        self.assertEqual((q0['n'], q0['timely_lower'], q0['status'], q0['conclusion'], q0['tolerance']),
                         (12, 11, 'met_counts', 'open', 0))

    def test_availability_failure_only_for_an_interruption_of_the_estimator(self):
        fails = {}
        for name in S63:
            _, rep, _ = run(EXAMPLES / name)
            fails[name] = [rep['stream']['availability']['u1'][m]['failures'] for m in s8.MODELS]
        self.assertEqual(fails, {'s63_close_rc1_w3': [0, 0], 's63_close_w10': [0, 0], 's63_close_w3': [0, 0],
                                 's63_exit_after_complete': [0, 0], 's63_kill_w3': [1, 1], 's63_nolog_b2': [0, 0],
                                 's63_receipt_dropped': [0, 0], 's63_stub_partial_w3': [1, 1],
                                 's63_tail_only': [1, 1]})

    # F5 (V5, finding 1): a non-zero exit code after a complete stream is no break and no availability failure
    def test_exit_code_after_a_complete_stream_is_counted_apart(self):
        _, rep, _ = run(EXAMPLES / 's63_exit_after_complete')
        st = rep['stream']
        self.assertEqual([(b['interruption'], b['signals']['returncode'], b['signals']['killed_at_stop'])
                          for b in st['blocks']], [(None, 1, True), (None, 2, False)])
        a = st['availability']['u1']['ordered']
        self.assertEqual((a['failures'], a['exit_after_complete']), (0, dict(blocks=2, killed_at_stop=1)))
        self.assertEqual(st['violations'], [])

    # F5 (V5, finding 2): the consumer closed its own end first; the later exit code 1 does not make it the estimator's
    def test_exit_code_after_the_consumers_close_is_a_channel_break(self):
        _, rep, _ = run(EXAMPLES / 's63_close_rc1_w3')
        b2 = rep['stream']['blocks'][1]
        self.assertEqual((b2['interruption'], b2['signals']['returncode'], b2['signals']['consumer_closed_first']),
                         ('channel', 1, True))
        a = rep['stream']['availability']['u1']['ordered']
        self.assertEqual((a['failures'], a['channel']), (0, dict(blocks=1, windows=6)))

    # F5 (V5, finding 3): without log no break is confirmed; own reason stream_unknown, receipts of the block allowed
    def test_block_without_log_opens_with_stream_unknown_not_stream_incomplete(self):
        _, rep, _ = run(EXAMPLES / 's63_nolog_b2')
        cells = rep['conditions']['u1']['models']['ordered']['cells']
        self.assertEqual({q: (v['open'], v['stream_lost'], v['stream_unknown'], v['n'], v['timely_lower'])
                          for q, v in cells.items()},
                         {'0': ([], 0, 0, 12, 12), '1': (['stream_unknown'], 0, 3, 3, 0)})
        (v,) = rep['stream']['violations']
        self.assertEqual((v['kind'], v['status'], v['lost_windows'], v['unconfirmed_windows'], v['first_missing']),
                         ('stream_unknown', 'unknown', [], [3, 4, 5, 6, 7, 8], None))
        self.assertFalse(any('stream_incomplete' in c['open'] for m in rep['conditions']['u1']['models'].values()
                             for c in m['cells'].values()))

    def test_tail_only_break_is_a_separate_violation_and_changes_no_count(self):
        _, rep, _ = run(EXAMPLES / 's63_tail_only', '--consumer')
        (v,) = rep['stream']['violations']
        self.assertEqual((v['kind'], v['cells'], v['non_tail_labelled'], v['tail_windows']), ('tail_only', [], {}, 3))
        self.assertFalse(any('stream_incomplete' in c['open'] for m in rep['conditions']['u1']['models'].values()
                             for c in m['cells'].values()))

    def test_single_missing_receipt_stays_in_scoring(self):
        _, rep, _ = run(EXAMPLES / 's63_receipt_dropped')
        self.assertEqual(rep['stream']['violations'], [])
        self.assertEqual([t['status'] for t in rep['stream']['tasks']], ['single_missing', 'complete'])
        q0 = rep['conditions']['u1']['models']['ordered']['cells']['0']
        self.assertEqual((q0['timely_lower'], q0['n'], q0['conclusion'], q0['open']), (11, 12, 'pass', []))
        self.assertEqual(rep['receipts']['undelivered'], {'ordered': 1, 'background': 1})

    def test_bind_lists_stream_json(self):
        _, rep, _ = run(EXAMPLES / 's63_kill_w3', '--bind')
        self.assertEqual(len(rep['inputs_sha256']), 12)
        self.assertEqual(rep['inputs_sha256']['stream.json'],
                         s8.sha((EXAMPLES / 's63_kill_w3' / 'stream.json').read_bytes()))


class Registration(unittest.TestCase):
    """stream.json is registered at T3 with the clock pin; a live run requires it."""

    def error(self, d, *extra):
        code, rep, _ = run(d, *extra)
        self.assertEqual(code, 2, rep)
        return rep['error']

    def test_live_run_requires_stream_json(self):
        self.assertEqual(self.error(EXAMPLES / 'base', '--live'), 'stream.json: required for a live run')
        code, rep, _ = run(EXAMPLES / 'base')
        self.assertEqual(code, 0)

    def test_unregistered_stream_json(self):
        c = Copy(self, 's63_kill_w3')
        c.register(stream_sha256=None)
        self.assertEqual(self.error(c.dir), 'stream.json: present without registered SHA-256')

    def test_registered_stream_json_removed(self):
        c = Copy(self, 's63_kill_w3')
        (c.dir / 'stream.json').unlink()
        self.assertEqual(self.error(c.dir), 'stream.json: registered but missing')

    def test_stream_json_changed_after_registration(self):
        c = Copy(self, 's63_kill_w3')
        st = c.stream()
        st['blocks'][1]['signals']['stderr_bytes'] = 7
        (c.dir / 'stream.json').write_bytes(s8.pack(st))
        self.assertEqual(self.error(c.dir), 'stream.json: SHA-256 differs from the registered value')

    def test_old_registered_json_without_stream_key_still_reads(self):
        code, rep, _ = run(EXAMPLES / 'k4_receipts')
        self.assertEqual(code, 0)
        self.assertNotIn('stream', rep)


class Consistency(unittest.TestCase):
    """Every derived field of stream.json is recomputed by score8; a registered but inconsistent file is an error."""

    def bad(self, name, change, message):
        c = Copy(self, name)
        st = c.stream()
        change(st)
        c.put_stream(st)
        code, rep, _ = run(c.dir)
        self.assertEqual((code, rep), (2, dict(error=message)))

    def test_close_relabelled_as_an_interruption_of_the_estimator(self):
        def f(st):
            st['blocks'][1]['interruption'] = 'estimator'
        self.bad('s63_close_w3', f, 'stream.json: break of block b2')

    def test_kill_relabelled_as_a_channel_break(self):
        def f(st):
            st['blocks'][1]['interruption'] = 'channel'
        self.bad('s63_kill_w3', f, 'stream.json: break of block b2')

    def test_break_hidden_as_single_missing(self):
        def f(st):
            st['tasks'][1].update(status='single_missing', first_missing=None)
        self.bad('s63_kill_w3', f, 'stream.json: status of task taskb0000000')

    def test_wrong_first_missing(self):
        def f(st):
            st['tasks'][1]['first_missing'] = 4
        self.bad('s63_kill_w3', f, 'stream.json: status of task taskb0000000')

    def test_single_missing_called_complete(self):
        def f(st):
            st['tasks'][0]['status'] = 'complete'
        self.bad('s63_receipt_dropped', f, 'stream.json: status of task taska0000000')

    def test_gap_inside_the_stream(self):
        def f(st):
            st['tasks'][1].update(received=[1, 3])
            st['blocks'][1]['received_windows'] = 2
        self.bad('s63_kill_w3', f, 'stream.json: windows missing inside the stream of task taskb0000000')

    def test_receipt_of_a_window_not_received_on_the_stream(self):
        def f(st):
            st['tasks'][0].update(received=[1, 2], status='break_confirmed', first_missing=3)
            st['blocks'][0].update(received_windows=2, interruption='channel', **{'break': True})
        self.bad('s63_receipt_dropped', f,
                 'stream.json: receipt of a window not received on the stream in task taska0000000')

    def test_window_counts_of_a_block(self):
        def f(st):
            st['blocks'][1]['planned_windows'] = 9
        self.bad('s63_kill_w3', f, 'stream.json: window counts of block b2')

    def test_blocks_differ_from_holder(self):
        def f(st):
            st['blocks'].pop()
        self.bad('s63_kill_w3', f, 'stream.json: blocks differ from holder.json')

    def test_plan_sum(self):
        def f(st):
            st['plan_sha256'] = '0' * 64
        self.bad('s63_kill_w3', f, 'stream.json: header')

    def nolog(self, keep_b):
        """s63_kill_w3 with block b2 without log; receipt lines of task b kept only for windows in keep_b."""
        c = Copy(self, 's63_kill_w3')
        st = c.stream()
        st['blocks'][1].update(log_present=False, signals=dict.fromkeys(s8.SIGNALS), received_windows=0,
                               interruption='unknown', **{'break': False})
        st['tasks'][1].update(received=[], status='unknown', first_missing=None)
        lines = [x for x in (c.dir / 'receipts.jsonl').read_bytes().splitlines(keepends=True)
                 if json.loads(x)['task'] != 'taskb0000000' or json.loads(x)['window'] in keep_b]
        (c.dir / 'receipts.jsonl').write_bytes(b''.join(lines))
        for name in ('clock.json', 'mismatches.json'):
            (c.dir / name).unlink()
        r = subprocess.run([sys.executable, '-I', str(HERE / 'score8.py'), 'derive', str(c.dir)], capture_output=True)
        self.assertEqual(r.returncode, 0)
        c.register(clock_pin=s8.sha((c.dir / 'clock.json').read_bytes()),
                   mismatches_sha256=s8.sha((c.dir / 'mismatches.json').read_bytes()))
        c.put_stream(st)
        return c, st

    def test_block_without_log_and_without_receipts_is_unknown(self):
        # V5 p2b: before F5 the cells were open with stream_incomplete although no break was confirmed
        c, _ = self.nolog(())
        code, rep, _ = run(c.dir)
        self.assertEqual(code, 0, rep)
        a = rep['stream']['availability']['u1']['ordered']
        self.assertEqual((a['failures'], a['unknown']), (0, dict(blocks=1, windows=8)))
        cells = rep['conditions']['u1']['models']['ordered']['cells']
        self.assertEqual({q: (v['stream_lost'], v['stream_unknown'], v['open']) for q, v in cells.items()},
                         {'0': (0, 2, ['stream_unknown']), '1': (0, 3, ['stream_unknown'])})
        self.assertEqual([(v['kind'], v['status']) for v in rep['stream']['violations']],
                         [('stream_unknown', 'unknown')])

    def test_block_without_log_with_receipts_is_not_refused(self):
        # V5 p2: before F5 the whole run was refused (receipt of a window not received on the stream)
        c, _ = self.nolog((1, 2))
        code, rep, _ = run(c.dir)
        self.assertEqual(code, 0, rep)
        self.assertEqual(rep['stream']['availability']['u1']['ordered']['unknown'], dict(blocks=1, windows=6))

    def test_block_without_log_cannot_claim_a_break_or_a_lost_window(self):
        c, st = self.nolog(())
        st['blocks'][1]['break'] = True
        c.put_stream(st)
        self.assertEqual(run(c.dir)[:2], (2, dict(error='stream.json: break of block b2')))
        st['blocks'][1]['break'] = False
        st['tasks'][1].update(status='break_confirmed', first_missing=1)
        c.put_stream(st)
        self.assertEqual(run(c.dir)[:2], (2, dict(error='stream.json: status of task taskb0000000')))

    def test_complete_stream_with_exit_code_one_needs_no_interruption(self):
        # V5 p1: before F5 interruption null was refused and estimator gave an availability failure
        def f(st):
            st['blocks'][1]['signals']['returncode'] = 1
            st['blocks'][1].update(interruption='estimator', **{'break': True})
        self.bad('s63_receipt_dropped', f, 'stream.json: break of block b2')
        c = Copy(self, 's63_receipt_dropped')
        st = c.stream()
        st['blocks'][1]['signals']['returncode'] = 1
        c.put_stream(st)
        code, rep, _ = run(c.dir)
        self.assertEqual(code, 0, rep)
        a = rep['stream']['availability']['u1']['ordered']
        self.assertEqual((a['failures'], a['estimator'], a['exit_after_complete']),
                         (0, dict(blocks=0, windows=0), dict(blocks=1, killed_at_stop=0)))

    def test_close_then_exit_code_one_is_not_relabelled_as_the_estimator(self):
        # V5 p3
        def f(st):
            st['blocks'][1]['interruption'] = 'estimator'
        self.bad('s63_close_rc1_w3', f, 'stream.json: break of block b2')

    def test_close_without_the_consumer_flag_is_the_estimator(self):
        # the same signals without consumer_closed_first: exit code 1 is the estimator's own signal
        def f(st):
            st['blocks'][1]['signals']['consumer_closed_first'] = False
        self.bad('s63_close_rc1_w3', f, 'stream.json: break of block b2')

    def test_break_signal_without_a_lost_window(self):
        for flag, value in (('eof_before_last_window', True), ('reply_timeout', True), ('ready_line_ok', False),
                            ('consumer_closed_first', True)):
            with self.subTest(flag=flag):
                def f(st):
                    st['blocks'][1]['signals'][flag] = value
                self.bad('s63_receipt_dropped', f, 'stream.json: break signals of block b2 without a lost window')

    def test_consumer_close_with_a_signal_of_the_estimator(self):
        def f(st):
            st['blocks'][1]['signals']['eof_before_last_window'] = True
        self.bad('s63_close_w3', f, 'stream.json: consumer_closed_first with a signal of the estimator in block b2')

    def test_estimator_signals(self):
        ok = dict(ready_line_ok=True, eof_before_last_window=False, partial_reply_line=False,
                  invalid_reply_line=False, reply_timeout=False, input_refused=False, consumer_closed_first=False,
                  killed_at_stop=False, returncode=0, stderr_bytes=0, trailing_stdout_bytes=0)
        self.assertFalse(s8.estimator_stopped(ok))
        self.assertFalse(s8.estimator_stopped(dict(ok, stderr_bytes=5, trailing_stdout_bytes=3)))
        # the consumer's own kill at stop is not a signal of the estimator
        self.assertFalse(s8.estimator_stopped(dict(ok, returncode=1, killed_at_stop=True)))
        self.assertTrue(s8.estimator_stopped(dict(ok, returncode=1, killed_at_stop=True, reply_timeout=True)))
        # interruption only with a lost window; consumer's close first decides channel
        self.assertIsNone(s8.interruption_kind(dict(ok, returncode=1), True, False))
        self.assertEqual(s8.interruption_kind(dict(ok, returncode=1), True, True), 'estimator')
        self.assertEqual(s8.interruption_kind(dict(ok, returncode=1, consumer_closed_first=True), True, True),
                         'channel')
        self.assertEqual(s8.interruption_kind(dict(ok, returncode=1, killed_at_stop=True), True, True), 'channel')
        self.assertEqual(s8.interruption_kind(dict.fromkeys(ok), False, False), 'unknown')
        for change in (dict(returncode=1), dict(returncode=-9), dict(returncode=None), dict(partial_reply_line=True),
                       dict(invalid_reply_line=True), dict(eof_before_last_window=True), dict(reply_timeout=True),
                       dict(input_refused=True), dict(ready_line_ok=False)):
            with self.subTest(change=change):
                self.assertTrue(s8.estimator_stopped(dict(ok, **change)))


class Decisions63(unittest.TestCase):
    """The two late_receipt choices confirmed in message 63, fixed on both sides of every boundary."""

    s, m, q = ('s', 't'), 'ordered', 3

    def flag(self, a, stop, k, lo, hi, status='no_match'):
        # window k answers q with receipt [lo, hi]; every other window 1..5 answers another class, no receipt
        calls = {(self.s, i): {self.m: self.q if i == k else 0} for i in range(1, 6)}
        return s8.late_receipt(self.s, a, stop, self.q, calls, {(self.s, k, self.m): (lo, hi)}, self.m, status)

    # choice 1: late_receipt counts only cuts strictly inside the interval; a cut exactly at the end is not counted
    def test_cut_exactly_at_the_end_is_not_in_late_receipt(self):
        self.assertFalse(self.flag(500 * MS, 600 * MS, 3, 620 * MS, 620 * MS))          # cut 600 = end
        self.assertTrue(self.flag(500 * MS, 600 * MS + 1, 3, 620 * MS, 620 * MS))       # 1 ns later: inside

    def test_cut_exactly_at_the_start_is_not_in_late_receipt(self):
        self.assertFalse(self.flag(400 * MS, 700 * MS, 2, 720 * MS, 720 * MS))          # cut 400 = start
        self.assertTrue(self.flag(400 * MS - 1, 700 * MS, 2, 720 * MS, 720 * MS))       # 1 ns earlier: inside

    def test_the_main_status_uses_the_same_cuts(self):
        # first_receipt takes the same windows: a cut at the end or the start never gives a hit
        calls, times = {3: self.q}, {3: (620 * MS, 620 * MS)}
        self.assertEqual(s8.first_receipt(500 * MS, 600 * MS, self.q, calls, times)[2], 'no_match')
        calls, times = {3: self.q}, {3: (650 * MS, 650 * MS)}
        self.assertEqual(s8.first_receipt(500 * MS, 700 * MS, self.q, calls, times)[2], 'within')

    # choice 2a: guaranteed receipt by t means hi <= t
    def test_guaranteed_receipt_by_t_means_hi_at_most_t(self):
        lower = (2, 420 * MS, 420 * MS)
        st = s8.consumer_state(600 * MS, [lower, (3, 600 * MS - 4000, 600 * MS)], 1, 0, lambda j: 1)
        self.assertEqual((st['holders'], st['uncertain']), ([3], False))                 # hi = t: guaranteed
        st = s8.consumer_state(600 * MS, [lower, (3, 600 * MS - 4000, 600 * MS + 1)], 1, 0, lambda j: 1)
        self.assertEqual((st['holders'], st['uncertain']), ([2, 3], True))               # hi = t + 1 ns: not

    # choice 2b: a receipt exactly at the end of the interval is not counted for the interval that ends there
    def test_receipt_exactly_at_the_end_is_not_timely_for_the_ending_interval(self):
        stop, cut = 500 * MS, 400 * MS
        self.assertEqual(s8.passes((stop, stop), cut, stop), (False, False))
        self.assertEqual(s8.passes((stop - 1, stop), cut, stop), (False, True))           # only possibly
        self.assertEqual(s8.passes((stop - 2, stop - 1), cut, stop), (True, True))

    def test_receipt_exactly_at_the_end_gives_no_hit_and_raises_the_late_flag(self):
        a, stop = 500 * MS, 700 * MS
        calls = {3: self.q}
        self.assertEqual(s8.first_receipt(a, stop, self.q, calls, {3: (stop, stop)})[2], 'no_match')
        self.assertEqual(s8.first_receipt(a, stop, self.q, calls, {3: (stop - 1, stop)})[2], 'uncertain')
        self.assertTrue(self.flag(a, stop, 3, stop, stop))                                # lo = end: late
        self.assertFalse(self.flag(a, stop, 3, stop - 1, stop, status='uncertain'))      # possible hit: no flag

    def test_receipt_exactly_at_the_end_is_not_held_at_the_deadline(self):
        # D_k = min(cut + 250, stop) - 1 ns: a receipt at stop is not received by D_k
        stop, k = 700 * MS, 3
        deadline = min(k * CUT + s8.LIMIT, stop) - 1
        st = s8.consumer_state(deadline, [(k, stop, stop)], self.q, 500 * MS, lambda j: self.q)
        self.assertEqual(st['outcomes'], ['nothing'])
        st = s8.consumer_state(deadline, [(k, stop - 1, stop - 1)], self.q, 500 * MS, lambda j: self.q)
        self.assertEqual(st['outcomes'], ['correct'])

    def test_examples_hold_both_boundaries(self):
        # m60_exact E: cut 600 at the end of q3 [500, 600), answer received after the end: no_match, no flag;
        # m60_boundaries: window 3 received with lo exactly at the end of its phase: no_match with the flag
        code, rep, _ = run(EXAMPLES / 'm60_exact', '--consumer')
        tr = {t['t_change_ns']: t['models']['ordered'] for t in rep['consumer']['transitions']}
        self.assertEqual(tr[500 * MS], dict(status='no_match', late_receipt=False))
        code, rep, _ = run(EXAMPLES / 'm60_boundaries', '--consumer')
        flags = [t['models']['ordered'] for t in rep['consumer']['transitions'] if t['to'] == 3]
        self.assertEqual(flags, [dict(status='no_match', late_receipt=True)])


if __name__ == '__main__':
    unittest.main()
