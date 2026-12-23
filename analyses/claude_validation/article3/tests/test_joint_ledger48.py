"""Tests for joint/ledger48_check.py (series closed_loop/ledger48 of Codex, message 15).

Run from analyses/claude_validation/article3:

    CV_MAIN_ROOT=<checkout of main> python -X utf8 -B -m unittest tests.test_joint_ledger48 -v

The class Rules uses synthetic inputs and needs no archive.  The classes Archive and
AlteredCopies need the series; they are skipped with a message when CV_MAIN_ROOT (or this
branch) has no closed_loop/ledger48.  A skip is not a pass.  AlteredCopies changes only
copies in a temporary directory: an altered input must make a check fail.
"""
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import ledger48_check as L  # noqa: E402

SERIES = L.series_dir()
SKIP = 'series closed_loop/ledger48 is absent (set CV_MAIN_ROOT to a checkout of main c10df67)'
A, B = 'a' * 32, 'b' * 32


def service(fields=('content',), stored=None):
    return dict(request=dict(fields=list(fields)),
                secondary=[dict(), dict(stored_digest=stored)] if fields == ('content',) else None)


class Rules(unittest.TestCase):
    def test_shortage_single_short_position(self):
        ledger = [[A, 12, 0, 31], [A, 12, 1, 8], [A, 12, 2, -32], [B, 12, 0, 31], [B, 12, 1, 8], [B, 12, 2, -23]]
        self.assertEqual(L.shortage(ledger, A), A)            # 31 + 8 - 32 = 7 < 12
        self.assertEqual(L.shortage(ledger, B), A)            # the other position is 16 >= 12

    def test_shortage_ambiguous_and_malformed(self):
        both = [[A, 12, 0, 5], [A, 12, 1, 1], [A, 12, 2, -1], [B, 12, 0, 5], [B, 12, 1, 1], [B, 12, 2, -1]]
        self.assertIsNone(L.shortage(both, A))
        with self.assertRaises(L.CheckError):
            L.shortage(both, 'c' * 32)                        # target not in the ledger
        with self.assertRaises(L.CheckError):
            L.shortage([[A, 12, 1, 5]], A)                     # ordinal out of order

    def test_assignment_rule(self):
        hist = [['use', 'e', 200], ['advertise', 's', 200]]
        self.assertEqual(L.assignment_rule(None, A, A, service(), hist), 'a0')     # no grant
        self.assertEqual(L.assignment_rule(A, A, A, service(), hist), 'a0')        # grant equals target
        self.assertEqual(L.assignment_rule(B, A, 'c' * 32, service(), hist), 'a0')  # conflicting box
        self.assertEqual(L.assignment_rule(B, A, A, service(('channel',)), hist), 'a0')
        self.assertEqual(L.assignment_rule(B, A, A, service(), hist), 'aS')        # advertised flag
        self.assertEqual(L.assignment_rule(B, A, A, service(stored='x'), hist), 'aE')  # used flag

    def test_ledger_grant(self):
        ledger = [[A, 12, 0, 31], [A, 12, 1, 8], [A, 12, 2, -32], [B, 12, 0, 31], [B, 12, 1, 8], [B, 12, 2, -23]]
        ep = dict(grant=B, distorted=None, reserve=dict(box=A, ledger=ledger), prep=dict(target=A))
        self.assertEqual(L.ledger_grant(ep), (A, 'needed'))
        ep = dict(ep, prep=dict(target=B), reserve=dict(box=B, ledger=ledger))
        self.assertEqual(L.ledger_grant(ep), (A, 'elsewhere'))
        ep = dict(ep, distorted='c' * 32)
        self.assertEqual(L.ledger_grant(ep), (None, 'conflict'))
        ep = dict(grant=B, distorted=None, reserve=dict(box=A, ledger=None), prep=dict(target=A))
        self.assertEqual(L.ledger_grant(ep), (B, 'fallback'))

    def test_phase_set(self):
        self.assertEqual(L.phase_set(A, A, A, 'q3'), ['q0'])
        self.assertEqual(L.phase_set(B, A, A, 'q3'), ['q3'])
        self.assertEqual(L.phase_set(None, A, A, 'q3'), ['q0', 'q3'])
        self.assertEqual(L.phase_set(A, A, B, 'q3'), ['q0', 'q3'])

    def test_regenerated_schedule_is_deterministic_and_complete(self):
        groups = [dict(pairs=[['%032x' % (2 * (10 * g + j)), '%032x' % (2 * (10 * g + j) + 1)] for j in range(10)],
                       link=('aligned', 'aligned', 'rerouted', 'missing')[g % 4]) for g in range(160)]
        first = list(L.regenerate(7, groups))
        self.assertEqual(first, list(L.regenerate(7, groups)))
        self.assertEqual(len(first), L.N_EPISODES)
        keys = {(r['block'], r['case'], r['extra'], r['policy']) for r in first}
        self.assertEqual(len(keys), L.N_EPISODES)
        self.assertTrue(all(set(r) >= {'grant', 'job', 'reference', 'link'} for r in first))


@unittest.skipIf(SERIES is None, SKIP)
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fresh = json.loads(L.dump(L.compute(SERIES)))
        cls.stored = json.loads(L.OUTPUT.read_bytes())

    def test_stored_json_equals_fresh_recount(self):
        skip = {'astra_commands', 'checks', 'all_checks_hold', 'fixation'}
        for key in sorted(set(self.stored) | set(self.fresh)):
            if key in skip:
                continue
            self.assertEqual(self.fresh.get(key), self.stored.get(key), key)
        fixation = dict(self.fresh['fixation'], pushes=self.stored['fixation']['pushes'])
        self.assertEqual(fixation, self.stored['fixation'])
        checks = dict(self.fresh['checks'], astra_commands=self.stored['checks']['astra_commands'])
        self.assertEqual(checks, self.stored['checks'])

    def test_all_checks_hold_and_revision(self):
        self.assertTrue(self.stored['all_checks_hold'])
        self.assertEqual(self.stored['main_revision'], 'c10df67')
        self.assertTrue(all(self.fresh['checks'].values()))

    def test_key_numbers(self):
        pm = self.fresh['per_mode']
        self.assertEqual(pm['ledger_phase']['pairs_both_norms'], [29, 160])
        self.assertEqual(pm['phase']['regular_failed'], [8, 160])
        p = self.fresh['paired']['ledger_phase/phase']
        self.assertEqual([p['won'], p['lost'], p['both'], p['neither']], [11, 6, 18, 125])
        self.assertEqual(self.fresh['run']['recipient_rows_all_tables'], 20800)
        self.assertEqual(self.fresh['profiles']['fifth_tick_model']['fifth_tick_completes'], 154)

    def test_astra_commands_were_run_unchanged(self):
        runs = self.stored['astra_commands']['runs']
        self.assertEqual([r['return_code'] for r in runs], [0, 0])
        self.assertEqual(runs[0]['tests_run'], 6)

    def test_no_absolute_paths_in_stored_json(self):
        text = L.OUTPUT.read_text(encoding='utf-8')
        self.assertNotRegex(text, r'[A-Za-z]:[\\/]|/Users/|/home/')


def copy_series(dest: Path) -> Path:
    target = dest / 'analyses' / 'article_chain_20261221' / 'closed_loop' / 'ledger48'
    (target / 'observed').mkdir(parents=True)
    for item in (SERIES / 'observed').iterdir():
        shutil.copyfile(item, target / 'observed' / item.name)
    for name in (*L.PINNED_CODE, 'README.md', 'result.json'):
        shutil.copyfile(SERIES / name, target / name)
    return target


def rewrite_jsonl(path: Path, index: int, change):
    lines = path.read_bytes().splitlines()
    row = json.loads(lines[index])
    change(row)
    lines[index] = L.canonical(row).rstrip(b'\n')
    path.write_bytes(b'\n'.join(lines) + b'\n')


@unittest.skipIf(SERIES is None, SKIP)
class AlteredCopies(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='ledger48_test_')
        self.series = copy_series(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_unaltered_copy_passes_integrity(self):
        self.assertTrue(L.integrity(L.load(self.series))['all_hold'])

    def test_changed_byte_fails_integrity(self):
        path = self.series / 'observed' / 'truth.jsonl'
        raw = bytearray(path.read_bytes())
        at = raw.index(b'"expected":"') + len(b'"expected":"')     # one hex digit of a position name
        raw[at] = ord('0') if raw[at] != ord('0') else ord('1')
        path.write_bytes(bytes(raw))
        self.assertFalse(L.integrity(L.load(self.series))['all_hold'])

    def test_changed_applied_action_is_detected(self):
        path = self.series / 'observed' / 'calls.jsonl'
        lines = path.read_bytes().splitlines()
        index = next(i for i, line in enumerate(lines)
                     if b'"kind":"apply"' in line and b'"applied":"a0"' in line)

        def change(row):
            row['reply']['answer']['applied'] = 'aE'
        rewrite_jsonl(path, index, change)
        result = L.compute(self.series, closed_loop=SERIES.parent)
        self.assertFalse(result['checks']['integrity'])
        self.assertFalse(result['checks']['replies_equal_node_journals'])
        self.assertFalse(result['checks']['readme_numbers'])
        self.assertFalse(result['all_checks_hold'])

    def test_changed_identity_breaks_the_join(self):
        path = self.series / 'observed' / 'calls.jsonl'

        def change(row):
            row['reply']['identity'] = dict(row['reply']['identity'], operation='f' * 32)
        rewrite_jsonl(path, 5, change)
        with self.assertRaises(L.CheckError):
            L.read_episodes(L.load(self.series))

    def test_changed_payload_in_recipient_database_is_detected(self):
        path = self.series / 'observed' / 'recipient.sqlite'
        with closing(sqlite3.connect(str(path))) as db:
            payload, = db.execute('SELECT payload FROM receipts WHERE rowid=1').fetchone()
            altered = bytes(payload).replace(b'"slot":', b'"slot" :', 1)
            db.execute('UPDATE receipts SET payload=? WHERE rowid=1', (altered,))
            db.commit()
        data = L.load(self.series)
        episodes = L.read_episodes(data)
        db = L.recipient_tables(path)
        out = L.attach_outcomes(episodes, db)
        n, d = out['payloads_equal_service_row_and_forwarded_input']
        self.assertEqual(d, 6400)
        self.assertLess(n, d)

    def test_exit_status_2_without_the_series(self):
        with tempfile.TemporaryDirectory() as empty, mock.patch.dict(os.environ, {'CV_MAIN_ROOT': empty}):
            if L.series_dir() is not None:
                self.skipTest('the branch itself contains ledger48')
            self.assertEqual(L.main(['--no-astra']), 2)


if __name__ == '__main__':
    unittest.main()
