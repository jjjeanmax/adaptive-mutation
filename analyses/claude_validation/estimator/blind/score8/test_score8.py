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


def pack(value):
    return (json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                       separators=(',', ':')) + '\n').encode('ascii')


class Examples(unittest.TestCase):
    def test_every_example_matches_expected(self):
        cases = sorted(p for p in EXAMPLES.iterdir() if (p / 'expected.json').exists())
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


if __name__ == '__main__':
    unittest.main()
