"""Small tests for series65.py on synthetic records (no repository data needed)."""
import json
import tempfile
import unittest
from pathlib import Path

import series65 as s


def ident(i):
    return dict(operation='op%d' % i, session='s%d' % i, task='t%d' % i)


def write_jsonl(path, rows):
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        for r in rows:
            f.write(json.dumps(r) + '\n')


def episode(i, policy, extra, counts, relayed=True, reason='match', mechanism=('q1',),
            host=False, late_ns=0):
    """Calls for one episode: next, apply, one step and one receipt per count."""
    idt = ident(i)
    t0 = 1_000_000 * i
    calls = [dict(peer='source', inputs={}, sent=t0, arrived=t0 + 1, ticket='x',
                  reply=dict(kind='next', identity=idt, answer={}))]
    calls.append(dict(peer='service', inputs={}, sent=t0 + 50, arrived=t0 + 51, ticket='x',
                      reply=dict(kind='apply', identity=idt, answer={'applied': 'a0'})))
    for slot, c in enumerate(counts, 1):
        row = dict(slot=slot, task=dict(part=c, status=200),
                   work=dict(status=200, elapsed=1000))
        if host:
            row['host'] = dict(cpu_pct=3.0, ready_s=0.1)
        calls.append(dict(peer='service', inputs={'slot': slot}, sent=t0 + 100 * slot,
                          arrived=t0 + 100 * slot + 1, ticket='x',
                          reply=dict(kind='step', identity=idt, answer=dict(row=row))))
        observed = row if relayed else dict(row, task=dict(part=c, status=200, own=True))
        calls.append(dict(peer='recorder', inputs={'observed': observed}, sent=t0 + 100 * slot + 2,
                          arrived=t0 + 100 * slot + 3 + late_ns, ticket='x',
                          reply=dict(kind='receipt', identity=idt,
                                     answer=dict(slot=slot, count=c, complete=c >= 3))))
    truth = dict(block=0, case='c', extra=extra, policy=policy, identity=idt)
    phases = list(s.PHASES) if mechanism is None else ['q0']
    answer = dict(reason=reason, phases=phases,
                  mechanism=None if mechanism is None else list(mechanism))
    issued = [dict(answer=answer, identity=idt, tick=t0 + 10,
                   issued=t0 + 20),
              dict(at=t0 + 30, candidate='a0', entry={}, identity=idt)]
    return calls, truth, issued


def make_archive(d, episodes):
    calls, truth, issued = [], [{'seed': 1}], []
    for e in episodes:
        c, t, i = e
        calls += c
        truth.append(t)
        issued += i
    write_jsonl(d / 'calls.jsonl', calls)
    write_jsonl(d / 'truth.jsonl', truth)
    write_jsonl(d / 'issued.jsonl', issued)


class ClosedLoop(unittest.TestCase):
    def run_archive(self, episodes):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'a').mkdir()
            make_archive(root / 'a', episodes)
            return s.closed_loop(root, 'x', 'a', 'issued.jsonl', None)

    def test_step_limit_and_relay(self):
        r = self.run_archive([episode(1, 'phase', False, [0, 1, 2, 3]),
                              episode(2, 'phase', True, [0, 0, 1, 2])])
        p = r['policies']['phase']
        self.assertEqual(r['max_receipt_slot'], 4)
        self.assertEqual(p['extra_not_complete_by_step4'], 1)
        self.assertEqual(p['extra_not_complete_by_step4_two_of_three'], 1)
        self.assertEqual(p['routine_complete_by_step4'], 1)
        self.assertEqual(p['receipts_equal_coordinator_copy'], 2)
        self.assertEqual(p['units_with_independent_recipient'], 0)
        self.assertEqual(p['units_with_items_3_4_and_errors_latency'], 1)
        self.assertEqual(p['units_all_five'], 0)

    def test_independent_copy_is_detected(self):
        r = self.run_archive([episode(1, 'phase', False, [0, 1, 2, 3], relayed=False),
                              episode(2, 'phase', True, [0, 1, 2, 3], relayed=False)])
        p = r['policies']['phase']
        self.assertEqual(p['receipts_equal_coordinator_copy'], 0)
        self.assertEqual(p['units_with_independent_recipient'], 1)
        # a common deadline is still not observed: the item stays at zero
        self.assertEqual(p['units_all_five'], 0)

    def test_static_reason_counted(self):
        r = self.run_archive([episode(1, 'static', False, [1, 2, 3, 3], reason='static',
                                      mechanism=None),
                              episode(2, 'static', True, [1, 2, 3, 3], reason='static',
                                      mechanism=None)])
        q = r['policies']['static']
        self.assertEqual(q['estimate_reason_static'], 2)
        self.assertNotIn('extra_not_complete_by_step4', q)
        # both tasks delivered by step 4 before 3 s: settled at 3 s
        self.assertEqual((q['units_settled_at_3s_both_delivered'], q['units_open_at_3s']), (1, 0))

    def test_estimate_not_computed_for_direct_rule(self):
        r = self.run_archive([episode(1, 'observable', False, [0, 1, 2, 3], reason='observable',
                                      mechanism=None),
                              episode(2, 'observable', True, [0, 0, 1, 2], reason='observable',
                                      mechanism=None)])
        q = r['policies']['observable']
        self.assertEqual(q['estimate_timed_before_apply'], 2)
        self.assertEqual(q['estimate_computed_timed_before_apply'], 0)
        self.assertEqual(q['estimate_not_computed'], 2)
        self.assertEqual(q['estimate_not_computed_all_six_phases'], 2)
        self.assertEqual(q['estimate_not_computed_by_reason'], {'observable': 2})
        self.assertEqual(q['units_with_items_3_4_and_errors_latency'], 0)

    def test_favourable_block_is_open_at_3s(self):
        r = self.run_archive([episode(1, 'phase', False, [0, 1, 2, 3]),
                              episode(2, 'phase', True, [0, 0, 1, 2])])
        q = r['policies']['phase']
        self.assertEqual(q['units_favourable_by_step4'], 1)
        self.assertEqual(q['units_favourable_by_step4_open_at_3s'], 1)
        self.assertEqual((q['units_settled_at_3s_both_delivered'], q['units_open_at_3s']), (0, 1))

    def test_all_five_synthetic_block(self):
        # observed past step 4, independent recipient copy, computed estimate,
        # errors, latency, CPU and readiness: the block meets all five
        r = self.run_archive([episode(1, 'phase', False, [0, 1, 2, 3, 3], relayed=False, host=True),
                              episode(2, 'phase', True, [0, 0, 1, 2, 2], relayed=False, host=True)])
        q = r['policies']['phase']
        self.assertEqual(q['units_all_five'], 1)
        self.assertEqual(q['observed_at_or_after_deadline'], 2)
        self.assertEqual(q['cpu_and_ready_keys'], 2)
        # the same block with a receipt at or after 3 s instead of a fifth step
        r = self.run_archive([episode(1, 'phase', False, [0, 1, 2, 3], relayed=False, host=True,
                                      late_ns=s.DEADLINE_NS),
                              episode(2, 'phase', True, [0, 0, 1, 2], relayed=False, host=True,
                                      late_ns=s.DEADLINE_NS)])
        self.assertEqual(r['policies']['phase']['units_all_five'], 1)

    def test_all_five_needs_every_item(self):
        base = dict(relayed=False, host=True)
        cases = (dict(base, relayed=True), dict(base, host=False), dict(base, mechanism=None))
        for kw in cases:
            r = self.run_archive([episode(1, 'phase', False, [0, 1, 2, 3, 3], **kw),
                                  episode(2, 'phase', True, [0, 0, 1, 2, 2], **kw)])
            self.assertEqual(r['policies']['phase']['units_all_five'], 0, kw)
        # without the fifth step and before 3 s the deadline is not observed
        r = self.run_archive([episode(1, 'phase', False, [0, 1, 2, 3], **base),
                              episode(2, 'phase', True, [0, 0, 1, 2], **base)])
        self.assertEqual(r['policies']['phase']['units_all_five'], 0)


class Lab(unittest.TestCase):
    def test_lab_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cols = ['policy'] + ['X_' + m for m in s.MEASURES] + ['U_' + m for m in s.MEASURES]
            lines = [','.join(cols), ','.join(['keep'] + ['1'] * 8),
                     ','.join(['keep'] + ['1'] * 4 + [''] * 4)]
            (root / 'e.csv').write_text('\n'.join(lines) + '\n', encoding='utf-8')
            r = s.lab(root, 'r', 'e.csv')
        q = r['policies']['keep']
        self.assertEqual((q['windows'], q['measured_all_four_X'], q['forecast_all_four_U']), (2, 2, 1))
        self.assertEqual(q['has_old_new_probe_columns'], 0)
        self.assertEqual(q['units_all_five'], 0)

    def test_lab_probe_and_all_five(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cols = (['policy', 'expected_old_information_invalid', 'old_success', 'new_success']
                    + ['X_' + m for m in s.MEASURES] + ['U_' + m for m in s.MEASURES])
            lines = [','.join(cols),
                     ','.join(['full', 'True', 'False', 'True'] + ['1'] * 8),
                     ','.join(['full', 'False', 'True', 'True'] + ['1'] * 8)]
            (root / 'e.csv').write_text('\n'.join(lines) + '\n', encoding='utf-8')
            q = s.lab(root, 'r', 'e.csv')['policies']['full']
            self.assertEqual(q['has_old_new_probe_columns'], 2)
            self.assertEqual(q['old_information_expected_invalid'], 1)
            self.assertEqual(q['old_information_expected_invalid_and_old_failed'], 1)
            self.assertEqual(q['new_information_succeeded'], 2)
            self.assertEqual(q['units_all_five'], 0)
            cols2 = cols + ['extra_deadline_outcome', 'recipient_record', 'routine_outcome']
            lines = [','.join(cols2), ','.join(['full', 'True', 'False', 'True'] + ['1'] * 11)]
            (root / 'f.csv').write_text('\n'.join(lines) + '\n', encoding='utf-8')
            q = s.lab(root, 'r', 'f.csv')['policies']['full']
            self.assertEqual(q['units_all_five'], 1)


class RecipientDb(unittest.TestCase):
    def test_slot_check_and_range(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / 'recipient.sqlite'
            con = sqlite3.connect(str(f))
            con.execute('CREATE TABLE receipts (op TEXT, slot INTEGER NOT NULL '
                        'CHECK(slot BETWEEN 1 AND 4))')
            con.executemany('INSERT INTO receipts VALUES (?, ?)', [('a', 1), ('a', 4)])
            con.commit()
            con.close()
            r = s.recipient_db(f)
            self.assertIsNone(s.recipient_db(Path(tmp) / 'absent.sqlite'))
        self.assertEqual(r, dict(check_slot_between_1_and_4=1, receipts=2, min_slot=1, max_slot=4))


class DocRows(unittest.TestCase):
    def test_doc_all_five(self):
        yes = {k: s.item(s.YES) for k in ('a', 'b')}
        self.assertIsNone(s.doc_all_five(yes))
        self.assertEqual(s.doc_all_five(dict(yes, c=s.item(s.NO))), 0)
        rows = s.doc_rows()
        self.assertTrue(all(r['units_all_five'] == 0 for r in rows))
        stand = [r for r in rows if r['series'] == 'stand-3.4']
        self.assertEqual(sorted(r['N'] for r in stand), [0, 11])


class Check(unittest.TestCase):
    def test_check_detects_difference(self):
        original = s.build
        s.build = lambda root: {'a': 1}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                f = Path(tmp) / 'x.json'
                f.write_bytes(s.dump({'a': 1}))
                self.assertEqual(s.main(['--root', tmp, '--check', str(f)]), 0)
                f.write_bytes(s.dump({'a': 2}))
                self.assertEqual(s.main(['--root', tmp, '--check', str(f)]), 1)
        finally:
            s.build = original

    def test_dump_is_deterministic(self):
        self.assertEqual(s.dump({'b': 1, 'a': 'я'}), s.dump({'a': 'я', 'b': 1}))


if __name__ == '__main__':
    unittest.main()
