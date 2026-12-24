"""Tests of score8.py: every example gives exactly its expected.json; corrupted inputs give explicit errors.

Run: python -I test_score8.py   (temporary copies are made inside this directory and removed)
"""
import json
import shutil
import subprocess
import sys
import tempfile
import hashlib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXAMPLES = HERE / 'examples'
REGISTERED = {'plan_sha256': 'plan.json', 'answers_sha256': 'answers.json', 'labels_sha256': 'labels.jsonl',
              'changes_sha256': 'changes.jsonl', 'conditions_pin': 'conditions.json', 'holder_sha256': 'holder.json',
              'clock_pin': 'clock.json', 'mismatches_sha256': 'mismatches.json'}


def run(d, *extra):
    out = subprocess.run([sys.executable, '-I', str(HERE / 'score8.py'), 'score', str(d), *extra],
                         capture_output=True)
    return out.returncode, json.loads(out.stdout.decode('ascii')), out.stderr


def jsonl_rows(p):
    return [json.loads(x) for x in p.read_bytes().decode('utf-8').splitlines()]


def consumer_only(d):
    return set(json.loads((d / 'expected.json').read_text(encoding='utf-8'))) == {'consumer'}


def pack(value):
    return (json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                       separators=(',', ':')) + '\n').encode('ascii')


class Examples(unittest.TestCase):
    def test_every_example_matches_expected(self):
        # examples of Codex message 59 hold the consumer block only; they are checked in Consumer below
        cases = sorted(p for p in EXAMPLES.iterdir() if (p / 'expected.json').exists() and not consumer_only(p))
        self.assertGreaterEqual(len(cases), 14)
        for d in cases:
            with self.subTest(case=d.name):
                code, got, err = run(d)
                want = json.loads((d / 'expected.json').read_text(encoding='utf-8'))
                self.assertEqual(code, 2 if 'error' in want else 0, err)
                self.assertEqual(got, want)

    def test_bind_adds_only_hashes(self):
        code, got, _ = run(EXAMPLES / 'base', '--bind')
        self.assertEqual(code, 0)
        hashes = got.pop('inputs_sha256')
        self.assertEqual(len(hashes), 11)
        self.assertEqual(got, json.loads((EXAMPLES / 'base' / 'expected.json').read_text(encoding='utf-8')))


class Corrupted(unittest.TestCase):
    """Each test copies one example, breaks one input and expects {"error": ...} with exit code 2."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='score8_')
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def copy(self, name):
        d = self.root / name
        shutil.copytree(EXAMPLES / name, d)
        return d

    def fails(self, d, text):
        code, got, _ = run(d)
        self.assertEqual(code, 2)
        self.assertIn(text, got['error'])

    def register(self, d):
        """Re-register the sums of the edited inputs, so that the check under test is reached."""
        reg = json.loads((d / 'registered.json').read_bytes())
        reg.update({k: hashlib.sha256((d / f).read_bytes()).hexdigest() for k, f in REGISTERED.items()})
        (d / 'registered.json').write_bytes(pack(reg))

    def edit_json(self, path, change, register=True):
        data = json.loads(path.read_bytes())
        change(data)
        path.write_bytes(pack(data))
        if register:
            self.register(path.parent if path.parent.name != 'schedules' else path.parent.parent)

    def edit_jsonl(self, path, change, register=True):
        rows = jsonl_rows(path)
        rows = change(rows)
        path.write_bytes(b''.join(pack(r) for r in rows))
        if register:
            self.register(path.parent)

    def test_merged_labels_give_the_same_report(self):
        d = self.copy('k3_merge_q0')
        self.edit_jsonl(d / 'labels.jsonl', lambda rows: [dict(rows[0], intervals=[
            dict(start_ns=0, stop_ns=rows[0]['intervals'][-1]['stop_ns'], phase=0)])])
        code, got, _ = run(d)
        self.assertEqual(code, 0)
        self.assertEqual(got, json.loads((EXAMPLES / 'k3_merge_q0' / 'expected.json').read_text(encoding='utf-8')))

    def test_unused_schedule_changed_after_registration(self):
        d = self.copy('k1_schedules')
        self.edit_json(d / 'schedules' / 'schedule_2.json', lambda s: s['tasks'][-1].update(task='taskz0000000'))
        self.fails(d, 'schedule_2: SHA-256 differs from the registered pin')

    def test_missing_schedule(self):
        d = self.copy('k1_schedules')
        (d / 'schedules' / 'schedule_2.json').unlink()
        self.fails(d, 'schedules: number differs from registered pins')

    def test_topup_stopped_while_short(self):
        d = self.copy('k1_schedules')
        self.edit_json(d / 'holder.json', lambda h: h['topup'].update(K=2))
        self.fails(d, 'top-up stopped while cells are short')

    def test_batch_label_differs_from_schedule(self):
        d = self.copy('k1_schedules')
        def move(h):
            # block r (tasks r2 and u) claimed for batch 1; B = 2 so only the schedule check can catch it
            h['topup']['B'] = 2
            for t in h['tasks']:
                if t['block'] == 'r':
                    t['batch'] = 1
        self.edit_json(d / 'holder.json', move)
        self.fails(d, 'holder.json: batch 0 differs from the tasks added by schedule_0')

    def test_batch_size_differs(self):
        d = self.copy('k1_schedules')
        self.edit_json(d / 'holder.json', lambda h: h['tasks'][-1].update(batch=0))
        self.fails(d, 'holder.json: batch 1 has not B blocks in u1')

    def test_conditions_match_no_schedule(self):
        d = self.copy('base')
        self.edit_json(d / 'conditions.json', lambda c: c['tasks'].reverse())
        self.fails(d, 'conditions.json: matches no registered schedule')

    def test_clock_not_derived_from_receipts(self):
        d = self.copy('base')
        self.edit_json(d / 'clock.json', lambda c: c['records'].pop())
        self.fails(d, 'clock.json is not the derivation of receipts.jsonl')

    def test_sealed_mismatch_list_changed(self):
        d = self.copy('k4_receipts')
        self.edit_json(d / 'mismatches.json', lambda m: m['mismatched'].pop())
        self.fails(d, 'mismatches.json is not the derivation of receipts.jsonl')

    def test_convenient_receipt_chosen_by_hand(self):
        d = self.copy('k4_integrity')
        # drop the late duplicate from the original receipts: the sealed derivation no longer matches
        self.edit_jsonl(d / 'receipts.jsonl', lambda rows: rows[:1] + rows[2:])
        self.fails(d, 'clock.json is not the derivation of receipts.jsonl')

    def test_unverified_binding_with_labels(self):
        d = self.copy('k2_whole_tasks')
        self.edit_json(d / 'conditions.json', lambda c: c['tasks'][0].update(binding_verified=False))
        self.fails(d, 'binding_verified = false has labels')

    def test_labels_do_not_cover_plan(self):
        d = self.copy('base')
        self.edit_jsonl(d / 'labels.jsonl', lambda rows: [rows[0], dict(rows[1], intervals=[
            dict(start_ns=0, stop_ns=1_000_000_000, phase=0)])])
        self.fails(d, 'labels.jsonl: intervals do not cover the plan windows')

    def test_duplicate_json_key(self):
        d = self.copy('base')
        blob = (d / 'plan.json').read_bytes()
        (d / 'plan.json').write_bytes(blob.replace(b'{"models"', b'{"version":"x","models"', 1))
        self.fails(d, 'duplicate key')

    def test_answer_below_threshold(self):
        d = self.copy('base')

        def lower(a):
            a['rows'][0]['answers']['ordered']['probabilities'] = [.8, .2, 0., 0., 0., 0.]
        self.edit_json(d / 'answers.json', lower)
        self.fails(d, 'answers: threshold')

    def test_boundary_without_change_row(self):
        d = self.copy('base')
        self.edit_jsonl(d / 'changes.jsonl', lambda rows: [r for r in rows if r['t_change_ns'] != 700_000_000])
        self.fails(d, 'label boundary without row')

    def test_change_row_off_boundary(self):
        d = self.copy('base')

        def move(rows):
            for r in rows:
                if r['t_change_ns'] == 700_000_000:
                    r['t_change_ns'] = 710_000_000
                    r['first_task_ns'] = 715_000_000  # keep 13.2 valid, so that the boundary check is reached
            return rows
        self.edit_jsonl(d / 'changes.jsonl', move)
        self.fails(d, 'is not a label boundary')

    def test_windows_differ_from_closure(self):
        d = self.copy('base')

        def move(rows):
            for r in rows:
                if r['kind'] == 'close' and r['t_change_ns'] == 500_000_000:
                    r['t_change_ns'] = 900_000_000
            return rows
        self.edit_jsonl(d / 'changes.jsonl', move)
        self.fails(d, 'plan windows differ from ceil(t_close/CUT) + 3')

    def test_receipt_line_malformed(self):
        d = self.copy('base')
        self.edit_jsonl(d / 'receipts.jsonl', lambda rows: [{k: v for k, v in rows[0].items() if k != 'resolution_ns'}]
                        + rows[1:])
        self.fails(d, 'receipts.jsonl: line 1')

    def test_receipts_without_final_lf(self):
        d = self.copy('base')
        (d / 'receipts.jsonl').write_bytes((d / 'receipts.jsonl').read_bytes()[:-1])
        self.fails(d, 'receipts.jsonl: must end with LF')

    def test_unopened_task_with_two_windows(self):
        d = self.copy('k1_schedules')
        self.edit_json(d / 'holder.json', lambda h: h['tasks'][0].update(opened=False))
        self.fails(d, 'unopened task: not one empty null window')

    def test_first_observation_before_change(self):
        d = self.copy('base')

        def early(rows):
            for r in rows:
                if r['t_change_ns'] == 300_000_000:
                    r['first_task_ns'] = 250_000_000
            return rows
        self.edit_jsonl(d / 'changes.jsonl', early)
        self.fails(d, 'changes.jsonl: first_task_ns before t_change_ns')

    def test_labels_changed_after_registration(self):
        d = self.copy('base')
        self.edit_jsonl(d / 'labels.jsonl', lambda rows: [dict(rows[0], intervals=[
            dict(i, start_ns=i['start_ns'] + (10_000_000 if i['start_ns'] == 300_000_000 else 0),
                 stop_ns=i['stop_ns'] + (10_000_000 if i['stop_ns'] == 300_000_000 else 0))
            for i in rows[0]['intervals']])] + rows[1:], register=False)
        self.fails(d, 'labels.jsonl: SHA-256 differs from the registered value')

    def test_every_registered_sum_is_checked(self):
        for key, name in REGISTERED.items():
            with self.subTest(file=name):
                d = self.copy('base') if not (self.root / 'base').exists() else self.root / 'base'
                self.register(d)
                self.edit_json(d / 'registered.json', lambda r: r.update({key: '0' * 64}), register=False)
                self.fails(d, name + ': SHA-256 differs from the registered value')

    def test_registered_mismatch_count(self):
        d = self.copy('k4_receipts')
        self.edit_json(d / 'registered.json', lambda r: r.update(mismatched=r['mismatched'] - 1), register=False)
        self.fails(d, 'mismatches.json: counts differ from the registered ones')

    def test_label_at_closure_differs_from_close_row(self):
        d = self.copy('k3_merge_q0')

        def null_close(rows):
            for r in rows:
                if r['kind'] == 'close':
                    r['state_before'] = r['state_after'] = None
            return rows
        self.edit_jsonl(d / 'changes.jsonl', null_close)
        self.fails(d, 'labels.jsonl: label at closure differs from the close row')

    def test_derive_never_overwrites(self):
        d = self.copy('base')
        out = subprocess.run([sys.executable, '-I', str(HERE / 'score8.py'), 'derive', str(d)], capture_output=True)
        self.assertEqual(out.returncode, 2)



class Consumer(unittest.TestCase):
    """Block consumer (Codex messages 59 and 60, DEFINITION_CONSUMER.md section 4): hand-derived examples and
    invariants."""

    def test_consumer_examples_match_expected(self):
        cases = sorted(p for p in EXAMPLES.iterdir() if (p / 'expected.json').exists() and consumer_only(p))
        self.assertEqual([p.name for p in cases], ['m59_after_end', 'm59_missing_receipt', 'm59_return_stale',
                                                   'm60_boundaries', 'm60_exact'])
        for d in cases:
            with self.subTest(case=d.name):
                code, got, err = run(d, '--consumer')
                self.assertEqual(code, 0, err)
                want = json.loads((d / 'expected.json').read_text(encoding='utf-8'))
                self.assertEqual(got['consumer'], want['consumer'])

    def test_flag_changes_no_other_field(self):
        for d in sorted(p for p in EXAMPLES.iterdir() if (p / 'expected.json').exists()):
            with self.subTest(case=d.name):
                code1, plain, _ = run(d)
                code2, full, _ = run(d, '--consumer')
                self.assertEqual(code1, code2)
                if 'error' in plain:
                    self.assertEqual(full, plain)
                    continue
                full.pop('consumer')
                self.assertEqual(full, plain)

    def test_denominators_and_timely_bounds_are_those_of_bound_1(self):
        for d in sorted(p for p in EXAMPLES.iterdir() if (p / 'expected.json').exists()):
            code, full, _ = run(d, '--consumer')
            if code:
                continue
            for c, part in full['conditions'].items():
                for m, mp in part['models'].items():
                    with self.subTest(case=d.name, condition=c, model=m):
                        mine = {q: [v['n'], v['timely_lower'], v['timely_upper']]
                                for q, v in full['consumer']['conditions'][c][m]['cells'].items()}
                        bound1 = {q: [v['n'], v['timely_lower'], v['timely_upper']]
                                  for q, v in mp['cells'].items() if v['n']}
                        self.assertEqual(mine, bound1)

    def test_every_labelled_window_listed_once_per_model(self):
        code, full, _ = run(EXAMPLES / 'k2_partial_gaps', '--consumer')
        self.assertEqual(code, 0)
        listed = [(w['task'], w['window']) for w in full['consumer']['windows']]
        self.assertEqual(len(listed), len(set(listed)))
        self.assertTrue(all(w['label'] is not None for w in full['consumer']['windows']))
        # task a: 14 windows, a4, a5, a9, a10 null; b: window 1 labelled (q0 to 330), 2-6 null; r: 27 windows,
        # r21, r22 null
        self.assertEqual(len(listed), 10 + 1 + 25)

    def _receipt_at(self, after_ns, gap_ns):
        """m59_return_stale with the receipt of task a window 3 moved; clock derived again, sums registered."""
        tmp = tempfile.TemporaryDirectory(prefix='score8_')
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name) / 'm59_return_stale'
        shutil.copytree(EXAMPLES / 'm59_return_stale', d)
        rows = jsonl_rows(d / 'receipts.jsonl')
        for r in rows:
            if r['task'] == 'taska0000000' and r['window'] == 3:
                r['after_ns'], r['before_ns'] = after_ns, after_ns - gap_ns
        (d / 'receipts.jsonl').write_bytes(b''.join(pack(r) for r in rows))
        for f in ('clock.json', 'mismatches.json'):
            (d / f).unlink()
        out = subprocess.run([sys.executable, '-I', str(HERE / 'score8.py'), 'derive', str(d)], capture_output=True)
        self.assertEqual(out.returncode, 0, out.stdout)
        reg = json.loads((d / 'registered.json').read_bytes())
        reg.update({k: hashlib.sha256((d / f).read_bytes()).hexdigest() for k, f in REGISTERED.items()})
        (d / 'registered.json').write_bytes(pack(reg))
        code, got, err = run(d, '--consumer')
        self.assertEqual(code, 0, err)
        return {(w['task'][4], w['window']): w['models'] for w in got['consumer']['windows']}

    def test_receipt_straddling_the_expiry_of_the_own_answer(self):
        # window 3 received in [849.998, 850.002] ms, its expiry is 850 (exclusive): at 849.999999 window 2 has
        # expired (650) and window 3 may or may not have arrived; the holder is uncertain because of the clock
        w = self._receipt_at(850_000_000, 1000)
        o = w['a', 3]['ordered']
        self.assertEqual(o['timely'], [False, True])
        self.assertEqual(o['late'], [False, True])
        self.assertEqual(o['at_cut'], dict(holders=[2], outcomes=['wrong'], stale=[True, True], uncertain=False))
        self.assertEqual(o['at_deadline'], dict(holders=[2, 3], outcomes=['correct', 'expired'], stale=[False, False],
                                                uncertain=True))
        self.assertEqual(w['a', 3]['background']['at_deadline']['outcomes'], ['expired', 'wrong'])
        self.assertEqual(w['a', 3]['background']['late'], [False, False])

    def test_late_receipt_of_an_older_window_does_not_replace_a_newer_one(self):
        # window 3 received at 1150 ms, after window 4 (1100): at 1249.999999 (deadline of window 5) window 4, the
        # highest delivered, is held (expired at 1050); the older packet does not come back
        w = self._receipt_at(1_150_000_000, 1000)
        dl = w['a', 5]['ordered']['at_deadline']
        self.assertEqual(dl, dict(holders=[4], outcomes=['expired'], stale=[False, False], uncertain=False))
        self.assertEqual(w['a', 3]['ordered']['after_newer'], [True, True])
        self.assertEqual(w['a', 5]['ordered']['at_cut']['holders'], [2])
        self.assertEqual(w['a', 5]['ordered']['at_cut']['outcomes'], ['expired'])

    def test_ambiguous_order_of_two_receipts_is_marked(self):
        # window 4 is received in [1099.998, 1100.002] ms. Window 3 moved to [1099.994, 1099.998]: hi_3 = lo_4, window
        # 3 cannot be strictly later; one nanosecond later the intervals overlap and the reverse order is possible
        # (after_newer [False, True]). The held window is 4 in both cases: the order of receipts does not matter
        w = self._receipt_at(1_099_996_000, 1000)
        self.assertEqual(w['a', 3]['ordered']['receipt_ns'], [1_099_994_000, 1_099_998_000])
        self.assertEqual(w['a', 4]['ordered']['receipt_ns'], [1_099_998_000, 1_100_002_000])
        self.assertEqual(w['a', 3]['ordered']['after_newer'], [False, False])
        w2 = self._receipt_at(1_099_996_001, 1000)
        self.assertEqual(w2['a', 3]['ordered']['after_newer'], [False, True])
        for ww in (w, w2):
            for key, where in ((('a', 5), 'at_deadline'), (('a', 6), 'at_cut')):
                st = ww[key]['ordered'][where]
                self.assertEqual(st['holders'], [4])
                self.assertFalse(st['uncertain'])

    def test_own_answer_received_at_its_cut_is_not_in_force_at_the_cut(self):
        # window 3 (cut 600 ms) received in [600.000, 600.003]: lo_3 = cut is allowed by the clock contract
        # (blind_timing.py:61, :64), but P3 excludes the answer of window k at its own cut by definition; it is
        # in force at the deadline (849.999999)
        w = self._receipt_at(600_001_000, 1000)
        o = w['a', 3]['ordered']
        self.assertEqual(o['receipt_ns'], [600_000_000, 600_003_000])
        self.assertEqual(o['timely'], [True, True])
        self.assertEqual(o['at_cut'], dict(holders=[2], outcomes=['wrong'], stale=[True, True], uncertain=False))
        self.assertEqual(o['at_deadline'], dict(holders=[3], outcomes=['correct'], stale=[False, False],
                                                uncertain=False))

    def test_expiry_is_250_ms_from_the_cut(self):
        code, full, _ = run(EXAMPLES / 'm60_boundaries', '--consumer')
        self.assertEqual(code, 0)
        self.assertEqual(full['consumer']['expiry_ns'], 250_000_000)
        self.assertEqual(full['consumer']['version'], 'score8-consumer/2')

    def test_error_example_gives_the_same_error_with_the_flag(self):
        code, got, _ = run(EXAMPLES / 'k1_needless_topup', '--consumer')
        self.assertEqual(code, 2)
        self.assertEqual(got, {'error': 'schedule_1 used although schedule_0 had no shortage'})


def report(name, *extra):
    code, got, err = run(EXAMPLES / name, *extra)
    assert code == 0, err
    return got


def keys_of(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from keys_of(v)
    elif isinstance(value, list):
        for v in value:
            yield from keys_of(v)


def all_examples():
    return sorted(p for p in EXAMPLES.iterdir() if (p / 'expected.json').exists())


class Decisions60(unittest.TestCase):
    """Codex message 60, decisions 1-3 for section 8: score8 already behaves so (no program change)."""

    # ---- decision 1
    def test_d1_main_shares_by_labelled_windows_and_gap_without_success(self):
        # k2_partial_gaps u1 ordered cell q0: null windows are not in n (bound 1); the penalty bound adds them to the
        # denominator with no timely success
        c = report('k2_partial_gaps')['conditions']['u1']['models']['ordered']['cells']['0']
        self.assertEqual((c['n'], c['null_windows'], c['penalty']['n']), (2, 2, 4))
        self.assertEqual((c['penalty']['timely_lower'], c['penalty']['timely_upper']),
                         (c['timely_lower'], c['timely_upper']))
        # every cell of every example: n2 = n + null windows, success unchanged, every attributed gap is either an
        # exclusion (unambiguous answer) or ambiguous (six-phase set), never a success
        for d in all_examples():
            code, got, _ = run(d)
            for cond in got.get('conditions', {}).values():  # the two error examples have none
                for m in cond['models'].values():
                    for q, cell in m['cells'].items():
                        with self.subTest(case=d.name, q=q):
                            pen = cell['penalty']
                            self.assertEqual(pen['n'], cell['n'] + cell['null_windows'])
                            self.assertEqual(pen['timely_lower'], cell['timely_lower'])
                            self.assertEqual(pen['timely_upper'], cell['timely_upper'])
                            self.assertEqual(pen['excluded'] - cell['excluded'] + pen['ambiguous'] - cell['ambiguous'],
                                             cell['null_windows'])

    def test_d1_unambiguous_answer_on_gap_excludes_six_phase_set_does_not(self):
        # k2_partial_gaps u1 ordered q0: the two windows of the gap 330-1200 of task b are answered 0 and the
        # six-phase set: penalty.excluded = 0 + 1, penalty.ambiguous = 0 + 1
        c = report('k2_partial_gaps')['conditions']['u1']['models']['ordered']['cells']['0']
        self.assertEqual((c['excluded'], c['penalty']['excluded']), (0, 1))
        self.assertEqual((c['ambiguous'], c['penalty']['ambiguous']), (0, 1))

    def test_d1_no_label_is_restored_for_null(self):
        # k2_partial_gaps u1 ordered q3: windows 9, 10 of task a lie in the null gap 1700-2050 between two q3
        # intervals and are answered 3, the class of both neighbours; they still count as potential exclusions and
        # give no timely success (no true label is put in place of null)
        c = report('k2_partial_gaps')['conditions']['u1']['models']['ordered']['cells']['3']
        self.assertEqual((c['null_windows'], c['penalty']['excluded'], c['excluded']), (2, 2, 0))
        self.assertEqual(c['penalty']['timely_lower'], c['timely_lower'])
        # and no consumer window carries a label for null
        w = report('k2_partial_gaps', '--consumer')['consumer']['windows']
        self.assertNotIn(('taska0000000', 9), [(x['task'], x['window']) for x in w])

    def test_d1_wrong_only_is_sensitivity_and_no_robustness_is_declared(self):
        # k2_partial_gaps u2 q0: bound 1 met_counts and conclusion pass, the conservative penalty bound fails, the
        # literal wrong_only reading passes: the report gives every reading and sensitive.unambiguous_excludes = true;
        # no field anywhere declares robustness
        c = report('k2_partial_gaps')['conditions']['u2']['models']['ordered']['cells']['0']
        self.assertEqual((c['status'], c['penalty']['status'], c['penalty']['status_wrong_only']),
                         ('met_counts', 'fail', 'met_counts'))
        self.assertEqual(c['sensitive'], dict(unambiguous_excludes=True, wrong_only=False))
        for d in all_examples():
            _, got, _ = run(d, '--consumer')
            self.assertFalse([k for k in keys_of(got) if 'robust' in k.lower()], d.name)

    # ---- decision 2
    def test_d2_q0_after_confirmed_closure_is_a_neighbour_once_per_class(self):
        # k3_null_edges: gap 1100-1500 closed straight out of null at 1500 (close row None -> 0, boundary
        # null_adjacent): its right neighbour is q0. q0 also borders the gap 250-450 on both sides, counted once.
        got = report('k3_null_edges')
        g = got['conditions']['u1']['gaps']
        self.assertEqual(got['closures'][0]['boundary'], 'null_adjacent')
        self.assertEqual([(i['start_ns'], i['left'], i['right'], i['windows']) for i in g['intervals']],
                         [(250_000_000, 0, 0, 1), (1_100_000_000, 2, 0, 2)])
        self.assertEqual(g['by_class'], {'0': 3, '2': 2})
        self.assertEqual(g['null_windows'], 3)  # unique windows apart

    def test_d2_no_q0_without_confirmed_closure(self):
        # k3_missing_closure: no close row (boundary missing), the gap 620-1600 has no right neighbour, no q0 added
        got = report('k3_missing_closure')
        g = got['conditions']['u1']['gaps']
        self.assertEqual(got['closures'][0]['boundary'], 'missing')
        self.assertIsNone(g['intervals'][0]['right'])
        self.assertEqual(g['by_class'], {'2': 2})
        self.assertNotIn('0', got['conditions']['u1']['models']['ordered']['cells'])

    def test_d2_partial_window_after_closure_stays_in_q0_with_own_counter(self):
        # k3_closure_between: closure 930, partial window 5 (cut 1000 after the closure) in q0, counter closure_partial
        got = report('k3_closure_between')
        cl = got['closures'][0]
        self.assertEqual((cl['partial_window'], cl['partial_label'], cl['partial_denominator']),
                         (5, 0, 'q0/closure_partial'))
        self.assertEqual(got['conditions']['u1']['q0_parts']['closure_partial'], 1)
        self.assertEqual(got['conditions']['u1']['models']['ordered']['cells']['0']['n'], 2)

    def test_d2_tail_and_closure_transition_apart_label_left_at_exact_boundary(self):
        # k3_tail_at_cut: closure at 800 = cut of window 4. Window 4 takes the left label q5 (cell q5 n = 2);
        # windows 5-7 are the three full tail windows (q0_parts.tail, diff.tail), in no cell; the closure transition
        # is listed with closure = true and counted only in diff.closure
        got = report('k3_tail_at_cut')
        u1 = got['conditions']['u1']
        o = u1['models']['ordered']
        self.assertEqual(got['closures'][0]['tail'], [5, 7])
        self.assertEqual(u1['q0_parts']['tail'], 3)
        self.assertEqual(o['diff']['tail']['0']['n'], 3)
        self.assertNotIn('0', o['cells'])
        self.assertEqual(o['cells']['5']['n'], 2)
        self.assertEqual([t['closure'] for t in got['transitions'] if t['t_change_ns'] == 800_000_000], [True])
        self.assertEqual(o['diff']['closure']['changes'], 1)
        self.assertEqual(sum(c['transitions']['changes'] for c in o['cells'].values()), 2)

    def test_d2_receipt_at_the_end_of_the_interval_is_late_and_denominator_kept(self):
        # m60_boundaries window 2: receipt [499.996, 500.000], hi = end of q2: not surely timely; window 3:
        # receipt [700.000, 700.004], lo = end of q3: not even possibly timely. Both stay in n.
        o = report('m60_boundaries')['conditions']['u1']['models']['ordered']
        self.assertEqual([o['cells'][q][f] for q in ('2', '3') for f in ('n', 'timely_lower', 'timely_upper')],
                         [2, 1, 2, 1, 0, 0])
        # all 13 windows of the task stay in a denominator: cells plus the three tail windows
        self.assertEqual(sum(c['n'] for c in o['cells'].values()) + o['diff']['tail']['0']['n'], 13)

    # ---- decision 3
    def test_d3_receipt_without_pair_of_readings_breaks_integrity(self):
        # k4_receipts window 8 of task a: receipt line 8 without before_ns. The original line stays in
        # receipts.jsonl and is listed in the sealed list (integrity, kind unmeasured_error); clock.json has no
        # record for it (no zero error); the window stays in n of q0 without timeliness; the cell is open.
        got = report('k4_receipts', '--consumer')
        self.assertEqual(got['receipts']['integrity'], [dict(line=8, session='sessb1000000', task='taska0000000',
                                                             window=8, kind='unmeasured_error')])
        line8 = jsonl_rows(EXAMPLES / 'k4_receipts' / 'receipts.jsonl')[7]
        self.assertEqual((line8['window'], line8['before_ns']), (8, None))
        clock = json.loads((EXAMPLES / 'k4_receipts' / 'clock.json').read_bytes())
        self.assertFalse([r for r in clock['records'] if r['task'] == 'taska0000000' and r['window'] == 8])
        for m in ('ordered', 'background'):
            c = got['conditions']['u1']['models'][m]['cells']['0']
            self.assertEqual((c['n'], c['conclusion'], c['open']), (3, 'open', ['receipt_integrity']))
        w8 = [w for w in got['consumer']['windows'] if w['task'] == 'taska0000000' and w['window'] == 8][0]
        self.assertEqual(w8['models']['ordered']['delivery'], 'receipt_integrity')
        self.assertEqual(w8['models']['ordered']['timely'], [False, False])

    def test_d3_no_zero_error_is_ever_substituted(self):
        for d in all_examples():
            clock = json.loads((d / 'clock.json').read_bytes())
            sealed = json.loads((d / 'mismatches.json').read_bytes())
            bad = {(x['task'], x['window']) for x in sealed['integrity']}
            with self.subTest(case=d.name):
                self.assertTrue(all(r['error_ns'] > 0 for r in clock['records']))
                self.assertFalse([r for r in clock['records'] if (r['task'], r['window']) in bad])

    def _base_with(self, change):
        tmp = tempfile.TemporaryDirectory(prefix='score8_')
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name) / 'base'
        shutil.copytree(EXAMPLES / 'base', d)
        rows = change(jsonl_rows(d / 'receipts.jsonl'))
        (d / 'receipts.jsonl').write_bytes(b''.join(pack(r) for r in rows))
        for f in ('clock.json', 'mismatches.json'):
            (d / f).unlink()
        out = subprocess.run([sys.executable, '-I', str(HERE / 'score8.py'), 'derive', str(d)], capture_output=True)
        self.assertEqual(out.returncode, 0, out.stdout)
        sealed = json.loads((d / 'mismatches.json').read_bytes())
        reg = json.loads((d / 'registered.json').read_bytes())
        reg.update({k: hashlib.sha256((d / f).read_bytes()).hexdigest() for k, f in REGISTERED.items()})
        reg.update(mismatched=len(sealed['mismatched']), integrity=len(sealed['integrity']))
        (d / 'registered.json').write_bytes(pack(reg))
        code, got, err = run(d)
        self.assertEqual(code, 0, err)
        return got

    def test_d3_missing_receipt_is_non_delivery_and_opens_nothing(self):
        # base, task a window 2 (cut 400, q1, answer 1, timely): its receipt line removed
        base = report('base')
        got = self._base_with(lambda rows: [r for r in rows if not (r['task'] == 'taska0000000' and r['window'] == 2)])
        c0, c1 = (x['conditions']['u1']['models']['ordered']['cells']['1'] for x in (base, got))
        self.assertEqual(got['receipts']['integrity'], [])
        self.assertEqual(got['receipts']['undelivered'], dict(ordered=1, background=1))
        self.assertEqual((c1['n'], c1['timely_lower']), (c0['n'], c0['timely_lower'] - 1))
        self.assertEqual(c1['open'], c0['open'])
        self.assertNotIn('receipt_integrity', c1['open'])

    def test_d3_unmeasured_receipt_opens_the_cell(self):
        # the same window with before_ns = null: integrity violation, the line kept, the cell q1 open
        base = report('base')

        def unmeasured(rows):
            for r in rows:
                if r['task'] == 'taska0000000' and r['window'] == 2:
                    r['before_ns'] = None
            return rows
        got = self._base_with(unmeasured)
        c0, c1 = (x['conditions']['u1']['models']['ordered']['cells']['1'] for x in (base, got))
        self.assertEqual([x['kind'] for x in got['receipts']['integrity']], ['unmeasured_error'])
        self.assertEqual((c1['n'], c1['timely_lower']), (c0['n'], c0['timely_lower'] - 1))
        self.assertEqual(c1['conclusion'], 'open')
        self.assertIn('receipt_integrity', c1['open'])


class Boundaries60(unittest.TestCase):
    """Codex message 60, consumer diagnostic: hand-derived boundary cases of m60_boundaries (README)."""

    @classmethod
    def setUpClass(cls):
        cls.full = report('m60_boundaries', '--consumer')
        cls.w = {w['window']: w for w in cls.full['consumer']['windows']}

    def test_main_scoring_250_inclusive_and_strictly_before_the_end(self):
        tr = {t['t_change_ns'] // 1_000_000: t['models'] for t in self.full['transitions']}
        # change at 100, first receipt [349.996, 350.000]: guaranteed exactly 250 ms -> within
        self.assertEqual([tr[100]['ordered'][f] for f in ('first_possible_ns', 'first_guaranteed_ns', 'status')],
                         [249_996_000, 250_000_000, 'within'])
        # change at 500, the only receipt of answer 3 starts exactly at the end 700 -> no hit
        self.assertEqual([tr[500][m]['status'] for m in ('ordered', 'background')], ['no_match', 'no_match'])
        o = self.full['conditions']['u1']['models']['ordered']['cells']
        # window 4: hi = cut + 250 exactly -> surely timely; window 5: lo = cut + 250 exactly -> possibly timely
        self.assertEqual(self.w[4]['models']['ordered']['timely'], [True, True])
        self.assertEqual(self.w[5]['models']['ordered']['timely'], [False, True])
        self.assertEqual((o['1']['timely_lower'], o['1']['timely_upper']), (4, 5))

    def test_lateness_after_the_end_gives_no_match_and_late_receipt_flag(self):
        tr = {t['t_change_ns'] // 1_000_000: t['models'] for t in self.full['consumer']['transitions']}
        self.assertEqual(tr[500]['ordered'], dict(status='no_match', late_receipt=True))
        self.assertEqual(tr[500]['background'], dict(status='no_match', late_receipt=False))  # answer 6, no hit
        self.assertFalse(any(m['late_receipt'] for t in (100, 700, 1900) for m in tr[t].values()))
        c = self.full['consumer']['conditions']['u1']['ordered']
        self.assertEqual(c['transitions']['3'], dict(changes=1, no_match=1, late_receipt=1))
        self.assertEqual(c['closure'], dict(changes=1, no_match=0, late_receipt=0))
        # m59_after_end: windows 2 and 4 delivered after the end of their short phases
        ae = {t['t_change_ns'] // 1_000_000: t['models']['ordered'] for t in
              report('m59_after_end', '--consumer')['consumer']['transitions']}
        self.assertEqual([ae[t]['late_receipt'] for t in (100, 300, 450, 700, 900)], [False, True, False, True, False])
        self.assertEqual(ae[450]['status'], 'uncertain')  # receipt straddles the end: a possible hit, no flag

    def test_receipt_exactly_at_the_end_of_the_phase(self):
        w2, w3 = self.w[2]['models']['ordered'], self.w[3]['models']['ordered']
        self.assertEqual((w2['receipt_ns'], w2['after_end']), ([499_996_000, 500_000_000], [False, True]))
        self.assertEqual((w3['receipt_ns'], w3['after_end'], w3['late']), ([700_000_000, 700_004_000], [True, True],
                                                                             [True, True]))
        self.assertEqual(self.w[2]['deadline_ns'], 499_999_999)
        self.assertEqual(w2['at_deadline'], dict(holders=[1, 2], outcomes=['correct', 'expired'],
                                                 stale=[False, False], uncertain=True))
        self.assertEqual(w3['at_deadline'], dict(holders=[2], outcomes=['expired'], stale=[False, False],
                                                 uncertain=False))

    def test_receipt_exactly_at_expiry(self):
        # window 4: hi = 1050 = expiry: at 1049.999999 it may or may not be held; window 5: lo = 1250 = expiry:
        # interval of validity empty, never a holder in any state. No evaluation moment of this example equals an
        # expiry or an end of a receipt interval, and window 6 (1220) arrives before window 5 anyway: these checks
        # hold whatever the exact boundary rules are; those rules are fixed by Exact60 and ConsumerState below
        self.assertEqual(self.w[4]['deadline_ns'], 1_049_999_999)
        self.assertEqual(self.w[4]['models']['ordered']['at_deadline'],
                         dict(holders=[3, 4], outcomes=['correct', 'expired'], stale=[False, False], uncertain=True))
        held = [h for w in self.w.values() for m in w['models'].values() for where in ('at_cut', 'at_deadline')
                for h in m[where]['holders']]
        self.assertNotIn(5, held)

    def test_reverse_order_older_packet_never_restores(self):
        # window 8 received at 1840, after window 9 (1830); window 5 at 1250, after window 6 (1220)
        for k in (5, 8):
            self.assertEqual(self.w[k]['models']['ordered']['after_newer'], [True, True])
        self.assertEqual(self.w[5]['models']['ordered']['at_deadline']['holders'], [6])
        self.assertEqual(self.w[8]['models']['ordered']['at_deadline']['holders'], [9])
        # m59_missing_receipt window 7: windows 5 (1300) and 6 (1220) received, 6 holds, no uncertainty
        mr = {w['window']: w for w in report('m59_missing_receipt', '--consumer')['consumer']['windows']}
        self.assertEqual(mr[7]['models']['ordered']['at_cut'], dict(holders=[6], outcomes=['correct'],
                                                                     stale=[False, False], uncertain=False))

    def test_six_phase_answer_received_first_stays_held_reverse_order(self):
        # window 9 (six-phase set, 1830) is received before window 8 (1840); when it arrived, window 7 had expired
        # (1650) and window 8 was not yet received: no active answer is cancelled here. At 1849.999999 window 9 is
        # the highest delivered and stays held; the older packet 8, received later, never becomes the holder
        w8 = self.w[8]['models']['ordered']
        self.assertEqual(self.w[8]['deadline_ns'], 1_849_999_999)
        self.assertLessEqual(w8['receipt_ns'][1], self.w[8]['deadline_ns'])
        self.assertEqual((w8['call'], self.w[9]['models']['ordered']['call']), (1, 6))
        self.assertEqual(w8['at_deadline'], dict(holders=[9], outcomes=['ambiguous'], stale=[False, False],
                                                 uncertain=False))
        # and it stays held at the cut of window 10 (2000 < 1800 + 250)
        self.assertEqual(self.w[10]['models']['ordered']['at_cut']['outcomes'], ['ambiguous'])

    def test_new_undetermined_answer_cancels_an_active_one_in_normal_order(self):
        # k3_null_edges window 8 (q0), ordered: the correct answer 0 of window 8 is received at 1620 and in force to
        # 1850; the six-phase answer of window 9 arrives at 1820: at 1849.999999 the consumer holds window 9
        ne = {w['window']: w for w in report('k3_null_edges', '--consumer')['consumer']['windows']}
        o8, o9 = ne[8]['models']['ordered'], ne[9]['models']['ordered']
        self.assertEqual((o8['call'], o9['call'], ne[8]['label']), (0, 6, 0))
        self.assertEqual((o8['receipt_ns'], o9['receipt_ns']), ([1_619_998_000, 1_620_002_000],
                                                               [1_819_998_000, 1_820_002_000]))
        self.assertEqual(ne[8]['deadline_ns'], 1_849_999_999)
        self.assertEqual(o9['at_cut'], dict(holders=[8], outcomes=['correct'], stale=[False, False], uncertain=False))
        self.assertEqual(o8['at_deadline'], dict(holders=[9], outcomes=['ambiguous'], stale=[False, False],
                                                 uncertain=False))
        # background answers 0 in window 9: the same holder, correct
        self.assertEqual(ne[8]['models']['background']['at_deadline']['outcomes'], ['correct'])


class Exact60(unittest.TestCase):
    """m60_exact (README): evaluation moments exactly on the boundaries of the consumer rules of message 60."""

    @classmethod
    def setUpClass(cls):
        cls.full = report('m60_exact', '--consumer')
        cls.w = {w['window']: w for w in cls.full['consumer']['windows']}

    def models(self, k, where):
        return [self.w[k]['models'][m][where] for m in ('ordered', 'background')]

    def test_a_answer_is_expired_at_its_expiry_exclusive(self):
        # q1 ends at 1050 ms + 1 ns: D_5 = 1050.000000 ms = expiry of window 4; window 5 not yet received
        self.assertEqual(self.w[5]['interval_ns'], [600_000_000, 1_050_000_001])
        self.assertEqual(self.w[5]['deadline_ns'], 1_050_000_000)
        self.assertEqual(self.w[4]['deadline_ns'], 1_049_999_999)
        for st in self.models(5, 'at_deadline'):
            self.assertEqual(st, dict(holders=[4], outcomes=['expired'], stale=[False, False], uncertain=False))
        for st in self.models(4, 'at_deadline'):  # one nanosecond earlier: still in force
            self.assertEqual(st, dict(holders=[4], outcomes=['correct'], stale=[False, False], uncertain=False))

    def test_b_receipt_starting_at_the_moment_is_a_possible_holder(self):
        # lo_7 = 1600 = cut of window 8: window 7 possibly received (correct), else window 6 (expired at 1450)
        self.assertEqual(self.w[7]['models']['ordered']['receipt_ns'], [1_600_000_000, 1_600_004_000])
        for st in self.models(8, 'at_cut'):
            self.assertEqual(st, dict(holders=[6, 7], outcomes=['correct', 'expired'], stale=[False, False],
                                      uncertain=True))

    def test_c_receipt_ending_at_the_moment_is_surely_received(self):
        # hi_6 = 1400 = cut of window 7: window 6 surely received, window 5 can no longer be held
        self.assertEqual(self.w[6]['models']['ordered']['receipt_ns'], [1_399_996_000, 1_400_000_000])
        for st in self.models(7, 'at_cut'):
            self.assertEqual(st, dict(holders=[6], outcomes=['correct'], stale=[False, False], uncertain=False))

    def test_d_six_phase_answer_cancels_the_active_answer_in_normal_order(self):
        for st in self.models(9, 'at_cut'):  # before window 9 arrives, window 8 is in force
            self.assertEqual(st, dict(holders=[8], outcomes=['correct'], stale=[False, False], uncertain=False))
        for st in self.models(8, 'at_deadline'):
            self.assertEqual(st, dict(holders=[9], outcomes=['ambiguous'], stale=[False, False], uncertain=False))
        self.assertTrue(all(m['after_newer'] == [False, False] for w in self.w.values() for m in w['models'].values()))

    def test_e_window_cut_at_the_end_of_the_interval_raises_no_late_flag(self):
        # q3 [500, 600): no cut strictly inside; window 3 (cut 600, left label q3) answers 3 and is received at
        # 620 after the end: late and after the end, transition no_match, late_receipt false
        self.assertEqual((self.w[3]['label'], self.w[3]['interval_ns']), (3, [500_000_000, 600_000_000]))
        o3 = self.w[3]['models']['ordered']
        self.assertEqual((o3['call'], o3['late'], o3['after_end']), (3, [True, True], [True, True]))
        tr = {t['t_change_ns']: t['models'] for t in self.full['consumer']['transitions']}
        for m in ('ordered', 'background'):
            self.assertEqual(tr[500_000_000][m], dict(status='no_match', late_receipt=False))
        self.assertFalse(any(v['late_receipt'] for t in tr.values() for v in t.values()))
        self.assertEqual(self.full['consumer']['conditions']['u1']['ordered']['transitions']['3'],
                         dict(changes=1, no_match=1, late_receipt=0))

    def test_main_scoring_of_the_exact_example(self):
        tr = {t['t_change_ns']: t['models']['ordered'] for t in self.full['transitions']}
        self.assertEqual([tr[t]['status'] for t in sorted(tr)], ['within', 'no_match', 'within', 'late', 'within'])
        self.assertEqual((tr[1_050_000_001]['first_possible_ns'], tr[1_050_000_001]['first_guaranteed_ns']),
                         (349_995_999, 349_999_999))
        cells = self.full['conditions']['u1']['models']['ordered']['cells']
        self.assertEqual({q: (v['n'], v['timely_lower'], v['timely_upper']) for q, v in cells.items() if v['n']},
                         {'0': (1, 1, 1), '1': (2, 1, 1), '2': (2, 2, 2), '3': (1, 0, 0), '4': (4, 3, 3)})


class ConsumerState(unittest.TestCase):
    """Direct calls of score8.consumer_state and score8.late_receipt at the exact boundaries (message 60)."""

    MS = 1_000_000

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(HERE))
        try:
            import score8
        finally:
            sys.path.remove(str(HERE))
        cls.s8 = score8

    def state(self, t, got, q=1, start=0, calls=None):
        calls = calls or {}
        return self.s8.consumer_state(t, got, q, start, lambda j: calls.get(j, q))

    def test_expiry_is_exclusive(self):
        got = [(3, 620 * self.MS, 620 * self.MS + 1)]  # window 3, in force to 3*200 + 250 = 850 ms
        self.assertEqual(self.state(850 * self.MS - 1, got)['outcomes'], ['correct'])
        self.assertEqual(self.state(850 * self.MS, got)['outcomes'], ['expired'])
        self.assertEqual(self.s8.EXPIRY, 250 * self.MS)

    def test_receipt_is_inclusive_at_its_lower_end(self):
        got = [(2, 420 * self.MS, 420 * self.MS), (3, 600 * self.MS, 600 * self.MS + 4000)]
        st = self.state(600 * self.MS, got)
        self.assertEqual((st['holders'], st['uncertain']), ([2, 3], True))
        st = self.state(600 * self.MS - 1, got)
        self.assertEqual((st['holders'], st['uncertain']), ([2], False))

    def test_surely_received_at_its_upper_end(self):
        got = [(2, 420 * self.MS, 420 * self.MS), (3, 600 * self.MS - 4000, 600 * self.MS)]
        st = self.state(600 * self.MS, got)
        self.assertEqual((st['holders'], st['uncertain']), ([3], False))
        st = self.state(600 * self.MS - 1, got)
        self.assertEqual((st['holders'], st['uncertain']), ([2, 3], True))

    def test_receipt_at_its_own_expiry_is_never_in_force(self):
        got = [(3, 850 * self.MS, 850 * self.MS)]  # received exactly at 850 = expiry: empty interval of validity
        self.assertEqual(self.state(850 * self.MS - 1, got)['outcomes'], ['nothing'])
        self.assertEqual(self.state(850 * self.MS, got)['outcomes'], ['expired'])

    def test_newer_six_phase_answer_replaces_an_active_one(self):
        got = [(2, 420 * self.MS, 420 * self.MS), (3, 620 * self.MS, 620 * self.MS)]
        st = self.state(640 * self.MS, got, q=1, calls={2: 1, 3: 6})  # window 2 in force to 650
        self.assertEqual((st['holders'], st['outcomes']), ([3], ['ambiguous']))
        st = self.state(610 * self.MS, got, q=1, calls={2: 1, 3: 6})
        self.assertEqual((st['holders'], st['outcomes']), ([2], ['correct']))

    def test_late_receipt_counts_only_cuts_strictly_inside(self):
        s, m, q = ('s', 't'), 'ordered', 3
        calls = {(s, 3): {m: q}}
        times = {(s, 3, m): (620 * self.MS, 620 * self.MS + 4000)}
        # [500, 600): cut 600 of window 3 is the end, not inside: no flag even with answer 3 received after the end
        self.assertFalse(self.s8.late_receipt(s, 500 * self.MS, 600 * self.MS, q, calls, times, m, 'no_match'))
        # [500, 601): cut 600 strictly inside and the receipt after the end: flag
        self.assertTrue(self.s8.late_receipt(s, 500 * self.MS, 601 * self.MS, q, calls, times, m, 'no_match'))
        # cut 400 of window 2 at the start of [400, 600) is not inside either
        calls2, times2 = {(s, 2): {m: q}}, {(s, 2, m): (620 * self.MS, 620 * self.MS)}
        self.assertFalse(self.s8.late_receipt(s, 400 * self.MS, 600 * self.MS, q, calls2, times2, m, 'no_match'))
        self.assertFalse(self.s8.late_receipt(s, 500 * self.MS, 601 * self.MS, q, calls, times, m, 'late'))


if __name__ == '__main__':
    unittest.main()
