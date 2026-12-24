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


def run_archive(episodes):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / 'a').mkdir()
        make_archive(root / 'a', episodes)
        return s.closed_loop(root, 'x', 'a', 'issued.jsonl', None)


class ClosedLoop(unittest.TestCase):
    def run_archive(self, episodes):
        return run_archive(episodes)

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


class GoalsAndJoint(unittest.TestCase):
    """Message 66: each goal and the joint outcome at the common deadline, one synthetic block per category.

    With coordinator receipts only a task is 'delivered' (complete receipt before 3 s on the coordinator clock) or
    'open'; a receipt that arrives at or after 3 s keeps the task open (rule 1 of message 66): there is no
    non-delivery and no confirmed joint success.
    """

    CASES = {
        # policy: (additional counts, additional late, routine counts, routine late)
        'dd': ([0, 1, 2, 3], 0, [0, 1, 2, 3], 0),     # both delivered: success excluded
        'do': ([0, 1, 2, 3], 0, [0, 0, 1, 2], 0),     # additional delivered, routine open: success excluded
        'od': ([0, 0, 1, 2], 0, [0, 1, 2, 3], 0),     # favourable by the four-step limit: open
        'oo': ([0, 0, 1, 2], 0, [0, 0, 1, 2], 0),     # both open: open
        'nd': ([0, 0, 1, 2], s.DEADLINE_NS, [0, 1, 2, 3], 0),   # late receipts of the additional task: open
        'on': ([0, 0, 1, 2], 0, [0, 0, 1, 2], s.DEADLINE_NS),   # late receipts of the routine task: open
        'no': ([0, 0, 1, 2], s.DEADLINE_NS, [0, 0, 1, 2], 0),   # late receipts of the additional task: open
        'dl': ([0, 1, 2, 3], s.DEADLINE_NS, [0, 1, 2, 3], 0),   # complete receipt of the additional task late: open
    }

    def joint(self):
        eps = []
        for i, (pol, (ac, al, rc, rl)) in enumerate(sorted(self.CASES.items())):
            eps.append(episode(2 * i + 1, pol, True, ac, late_ns=al))
            eps.append(episode(2 * i + 2, pol, False, rc, late_ns=rl))
        return run_archive(eps)['policies']

    def test_every_category(self):
        p = self.joint()
        want = {
            'dd': ('excluded_both_delivered', 'delivered', 'delivered'),
            'do': ('excluded_routine_open', 'delivered', 'open'),
            'od': ('open_routine_delivered', 'open', 'delivered'),
            'oo': ('open_routine_open', 'open', 'open'),
            'nd': ('open_routine_delivered', 'open', 'delivered'),
            'on': ('open_routine_open', 'open', 'open'),
            'no': ('open_routine_open', 'open', 'open'),
            'dl': ('open_routine_delivered', 'open', 'delivered'),
        }
        for pol, (cat, a, r) in want.items():
            j = p[pol]['joint_at_3s']
            self.assertEqual(j[cat], 1, pol)
            self.assertEqual(j['units'], 1, pol)
            self.assertEqual(j['additional'][a], 1, pol)
            self.assertEqual(j['routine'][r], 1, pol)
            self.assertEqual(j['matrix_additional_routine']['{}/{}'.format(a, r)], 1, pol)
            self.assertEqual(j[cat.split('_')[0]], 1, pol)
            self.assertEqual(j['excluded'] + j['open'], 1, pol)

    def test_only_two_statuses_and_empty_rule1_fields(self):
        p = self.joint()
        self.assertEqual(s.GOALS, ('delivered', 'open'))
        for pol, q in p.items():
            j = q['joint_at_3s']
            self.assertEqual(set(j['additional']), {'delivered', 'open'}, pol)
            self.assertEqual(set(j['routine']), {'delivered', 'open'}, pol)
            self.assertNotIn('confirmed', j, pol)
            self.assertNotIn('excluded_routine_not_delivered', j, pol)
            ph = j['rule1_placeholders']
            self.assertEqual({k: ph[k] for k in s.RULE1_PLACEHOLDERS}, {k: None for k in s.RULE1_PLACEHOLDERS})
            self.assertIn('правило 1 сообщения 66', ph['note'])

    def test_open_is_not_non_delivery_and_step4_stop_is_not_prevention(self):
        p = self.joint()
        # the additional task stopped at step 4 without its third part: the goal stays open, joint success open
        j = p['od']['joint_at_3s']
        self.assertEqual(j['additional'], {'delivered': 0, 'open': 1})
        self.assertEqual(j['open'], 1)
        self.assertEqual(p['od']['extra_not_complete_by_step4'], 1)
        # late receipts are not non-delivery either: the coordinator copy's arrival is not delivery at the recipient
        self.assertEqual(p['nd']['joint_at_3s']['additional'], {'delivered': 0, 'open': 1})
        # the older fields stay as they were: both outcomes known only when both delivered
        self.assertEqual(p['do']['units_settled_at_3s_both_delivered'], 0)
        self.assertEqual(p['do']['units_open_at_3s'], 1)

    def test_goal_status_edges(self):
        e = dict(start=0, receipts={1: dict(complete=True, arrived=s.DEADLINE_NS)})
        self.assertEqual(s.goal_status(e), 'open')   # complete receipt at 3 s on the coordinator clock: open
        e['receipts'][1]['complete'] = False
        self.assertEqual(s.goal_status(e), 'open')   # incomplete late receipt: open, not non-delivery
        e['receipts'][1].update(complete=True, arrived=s.DEADLINE_NS - 1)
        self.assertEqual(s.goal_status(e), 'delivered')
        self.assertEqual(s.goal_status(dict(start=None, receipts=e['receipts'])), 'open')
        self.assertEqual(s.goal_status(dict(start=0, receipts={})), 'open')   # no receipt: open, not non-delivery

    def test_stored_counts_of_message66(self):
        # numbers of the stored recount (series65.json next to this file; --check recomputes it from the records)
        f = Path(__file__).resolve().parent / 'series65.json'
        if not f.is_file():
            self.skipTest('series65.json is not next to the test')
        d = json.loads(f.read_text(encoding='utf-8'))
        c = d['message66_check']
        self.assertEqual(c['excluded_routine_open_five_series'], 132)
        self.assertEqual(c['excluded_routine_open_pilots'], {'pilot1': 2, 'pilot2': 0})
        self.assertEqual(c['extra_not_complete_by_step4_five_series'], 430)
        self.assertEqual(c['extra_not_complete_by_step4_pilots'], {'pilot1': 31, 'pilot2': 23})
        self.assertEqual(c['extra_not_complete_by_step4_all'], 484)
        self.assertIsNone(c['confirmed_all'])
        self.assertEqual(c['episodes_observed_at_or_after_deadline_all'], 0)
        self.assertEqual(c['rows_goal_status_equals_step4_counts'], c['rows_closed_loop'])
        j = d['joint_at_3s_by_series']
        self.assertEqual({n: j[n]['excluded_routine_open'] for n in c['five_series']},
                         dict(approval49=14, contrast26=16, disagreement48=32, ledger48=36, reservation=34))
        self.assertTrue(all(set(j[n]['additional']) == {'delivered', 'open'} for n in j))

    def test_consistency_with_step4_counts(self):
        p = self.joint()
        for pol, q in p.items():
            self.assertEqual(q['extra_goal_delivered'] + q['joint_at_3s']['additional']['open'], q['extra_tasks'])
            self.assertEqual(q['routine_goal_delivered'], q['routine_delivered_by_step4_before_3s'], pol)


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
