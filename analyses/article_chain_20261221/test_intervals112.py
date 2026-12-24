"""Synthetic-only tests for holder interval summaries."""
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import external105 as ex
import intervals112 as audit
from test_external105 import fixture, interval, receipt, sealed

MS = 1_000_000


def args(parts):
    return [v for obj in parts for v in sealed(obj)]


def report(parts):
    return audit.score(*args(parts))


def make(spans, answers=(3, 3, 3, 3), version='107'):
    plan, pred, labels, _ = fixture(version)
    labels['tasks'][1]['intervals'] = spans
    for row in pred['rows']:
        if row['task'] == plan['tasks'][1]['task']:
            t = row['tick']
            row['responses'] = [[t, answers[t - 4], 'observed']]
    return plan, pred, labels, receipt(pred)


def select(rows, tick):
    return next(row for row in rows if row['task'] == 'b' * 12
                and row['mode'] == 'agree' and row['tick'] == tick)


def metrics(parts):
    return report(parts)['all']['agree']


class Intervals(unittest.TestCase):
    def test_blind_grid_and_missing_whole_packet(self):
        for version in ('105', '107'):
            parts = make([interval(3, 0, 210*MS), interval(5, 210*MS, 240*MS),
                          interval(3, 240*MS)], version=version)
            rx = parts[-1]['rows']
            row = select(rx, 4)
            row['received_ns'] = 220*MS
            for dropped in (False, True):
                if dropped:
                    rx.remove(row)
                result = metrics(parts)
                phase = result['phases'][5]
                self.assertEqual(phase, result['transitions']['q3->q5'])
                self.assertEqual((phase['n'], phase['no_cut_possible'], phase['known_cuts']), (1, 1, 0))
                self.assertEqual((phase['onset_lower'], phase['onset_upper']), (0, 0))
                self.assertEqual((phase['request_lower'], phase['request_upper']), (0, 0))
                self.assertEqual(phase['wrong_at_receipt'], int(not dropped))
                self.assertEqual(result['phases'][3]['missing_receipt'], int(dropped))
                self.assertEqual(result['phases'][3]['n'], 2)
                self.assertEqual(result['transitions']['q5->q3']['onset_lower'], 1)
                self.assertEqual(result['requests'], 8)

    def test_cut_exactly_at_end_cannot_get_credit_even_if_code_returns(self):
        parts = make([interval(3, 0, 200*MS), interval(5, 200*MS, 240*MS),
                      interval(3, 240*MS)], (3, 1, 1, 1))
        select(parts[-1]['rows'], 4)['received_ns'] = 250*MS
        p = metrics(parts)['phases'][3]
        self.assertEqual((p['known_cuts'], p['no_cut_possible'], p['no_interior_cut_possible']), (4, 0, 1))
        self.assertEqual((p['correct_at_cut'], p['correct_at_receipt']), (1, 1))
        self.assertEqual((p['request_upper'], p['onset_upper']), (0, 0))

    def test_distinct_deadlines_and_horizon(self):
        parts = make([interval(3)], (1, 3, 3, 3))
        rx = select(parts[-1]['rows'], 5)
        for t, err, expected in ((250*MS, 0, (1, 1, 1, 1)),
                                 (250*MS+1, 1, (0, 1, 1, 1)),
                                 (250*MS+1, 0, (0, 0, 1, 1))):
            rx.update(received_ns=t, error_ns=err)
            p = metrics(parts)['phases'][3]
            self.assertEqual(tuple(p[k] for k in ('onset_lower', 'onset_upper',
                                                   'request_lower', 'request_upper')), expected)
        parts = make([interval(3, 0, 300*MS), interval(5, 300*MS)], (3, 3, 3, 5))
        p = metrics(parts)['phases'][5]
        self.assertEqual((p['truncated_lower'], p['deadline_censored_lower']), (1, 1))
        self.assertEqual((p['no_interior_cut_possible'], p['receipt_beyond'], p['request_upper']), (1, 1, 0))

    def test_start_uncertainty_requires_same_start_for_cut_and_deadline(self):
        parts = make([interval(3, 0, 200*MS, right=1), interval(5, 200*MS, 240*MS, left=1)],
                     (5, 3, 3, 3))
        # Last row required to label the rest of the task.
        parts[2]['tasks'][1]['intervals'].append(interval(3, 240*MS))
        result = metrics(parts)
        p = result['phases'][5]
        self.assertEqual((p['cut_possible_only'], p['known_cuts'], result['cut_boundary']), (1, 0, 1))
        self.assertEqual((p['onset_lower'], p['onset_upper']), (0, 1))
        self.assertEqual(result['receipt_boundary'], 1)

    def test_interval_logic_matches_exhaustive_integer_clock_assignments(self):
        # Artificial 1 ns uncertainties include equalities at both boundaries.
        for start, stop, at in product((200*MS, 200*MS+1), (250*MS, 250*MS+1), (250*MS-1, 250*MS)):
            parts = make([interval(3, 0, start, right=1), interval(5, start, stop, 1, 1),
                          interval(3, stop, left=1)], (5, 1, 1, 1))
            select(parts[-1]['rows'], 4).update(received_ns=at, error_ns=1)
            p = metrics(parts)['phases'][5]
            hits = [s < 200*MS and a < e and a <= s + ex.LIMIT
                    for s, e, a in product(range(start-1, start+2), range(stop-1, stop+2), range(at-1, at+2))]
            self.assertEqual((p['onset_lower'], p['onset_upper']), (all(hits), any(hits)))

    def test_clock_bounds_against_exhaustive_two_packet_oracle(self):
        # Two separate packets. Enumerate the four independent clocks, including
        # equalities at the request deadline and the shared phase end.
        start = 200*MS
        for stop, a, b in product((450*MS, 500*MS+1), (450*MS-1, 450*MS+1), (450*MS, 500*MS)):
            row = interval(5, start, stop, 1, 1)
            stream = ('synthetic', 'agree')
            sources = dict.fromkeys(range(4, 11), 'observed')
            calls = {(*stream, i): ({'source': 'observed'}, (i, 5 if i <= 5 else 1, 'observed'))
                     for i in sources}
            times = {(*stream, i): (t-1, t+1, 5) for i, t in ((4, a), (5, b))}
            p = audit._interval(row, 550*MS, stream, calls, times, sources, {})
            answers = []
            for s, e, x, y in product(*(range(v-1, v+2) for v in (start, stop, a, b))):
                arrivals = [(cut, t) for cut, t in ((200*MS, x), (250*MS, y)) if s < cut <= t < e]
                answers.append((any(t <= cut+ex.LIMIT for cut, t in arrivals),
                                any(t <= s+ex.LIMIT for _, t in arrivals)))
            for key, hits in zip(('request', 'onset'), zip(*answers)):
                self.assertEqual((p[key+'_lower'], p[key+'_upper']), (all(hits), any(hits)))

    def test_union_of_witnesses_is_guaranteed(self):
        # No one arrival works for the entire start range [199999999,200000001].
        self.assertTrue(audit._covers(199999999, 200000001,
                                      [(200000000, 200000001), (199999999, 199999999)]))
        self.assertFalse(audit._covers(199999999, 200000001,
                                       [(200000001, 200000001), (199999999, 199999999)]))
        # Horizon beyond 450 ms, two different answers cover the early and late starts.
        parts = make([interval(3, 0, 200*MS, right=1), interval(5, 200*MS, left=1)],
                     (5, 5, 1, 1))
        for item in parts[0]['tasks']:
            item['last_tick'] = 10
        for data in parts[1:3]:
            data['plan_sha256'] = sealed(parts[0])[1]
        rows = parts[1]['rows']
        for row in list(rows):
            if row['tick'] == 7:
                row['final'] = False
                row['responses'] = [[7, 1, 'observed']]
                for tick in range(8, 11):
                    rows.append(dict(row, tick=tick, final=tick == 10, responses=[[tick, 1, 'observed']]))
        parts = (*parts[:3], receipt(parts[1]))
        select(parts[-1]['rows'], 5)['received_ns'] = 450*MS
        self.assertEqual(metrics(parts)['phases'][5]['onset_lower'], 1)
        select(parts[-1]['rows'], 5)['received_ns'] += 1
        self.assertEqual(metrics(parts)['phases'][5]['onset_lower'], 0)

    def test_optional_transition_and_truncation(self):
        parts = make([interval(3, 0, 350*MS, right=1), interval(5, 350*MS, left=1)], (3, 3, 3, 5))
        result = metrics(parts)
        p = result['phases'][3]
        self.assertEqual((p['truncated_lower'], p['truncated_upper']), (0, 1))
        self.assertEqual((p['reaches_horizon_lower'], p['reaches_horizon_upper']), (0, 1))
        self.assertEqual(result['phases'][5]['n'], 0)
        self.assertEqual(result['possible_only'][5]['n'], 1)
        self.assertEqual(result['possible_transitions']['q3->q5']['request_upper'], 0)
        self.assertEqual(result['transitions'], {})
        parts = make([interval(3, 0, 350*MS), interval(5, 350*MS)])
        a = metrics(parts)
        self.assertEqual(a['outside'], 1)
        self.assertEqual((a['phases'][3]['truncated_upper'], a['phases'][3]['reaches_horizon_lower']), (0, 1))

    def test_missing_source_and_lost_receipt_are_distinct(self):
        plan, pred, labels, _ = make([interval(3)])
        for row in pred['rows']:
            if row['task'] != 'b' * 12:
                continue
            if row['tick'] == 4:
                row['responses'] = []
            if row['tick'] == 5:
                row.update(source='missing_source', responses=[[4, 6, 'missing_source'], [5, 6, 'missing_source']])
        rx = receipt(pred)
        rx['rows'].remove(select(rx['rows'], 6))
        p = metrics((plan, pred, labels, rx))['phases'][3]
        self.assertEqual((p['missing_source'], p['missing_source_at_issue']), (1, 2))
        self.assertEqual((p['unknown_at_cut'], p['missing_receipt']), (2, 1))
        self.assertEqual(p['onset_upper'], 0)

    def test_exactly_one_diagnostic_outcome_for_each_interval(self):
        for outcome in audit.OUTCOMES:
            with self.subTest(outcome=outcome):
                stop = {'no_cut_possible': 190, 'end_cut_only': 200}.get(outcome, 210) * MS
                plan, pred, labels, _ = make([interval(3, 0, stop), interval(2, stop)])
                for row in pred['rows']:
                    if row['task'] != 'b' * 12:
                        continue
                    if row['tick'] == 4:
                        if outcome == 'source_lost':
                            row.update(source='missing_source', responses=[[4, 6, 'missing_source']])
                        if outcome == 'no_singleton':
                            row.update(source='empty_window', responses=[])
                        if outcome == 'wrong_singletons':
                            row['responses'] = [[4, 2, 'observed']]
                    if row['tick'] == 5 and outcome == 'no_singleton':
                        row['responses'].insert(0, [4, 6, 'uncertain'])
                rx = receipt(pred)
                if outcome == 'correct_unconfirmed':
                    rx['rows'].remove(select(rx['rows'], 4))
                if outcome in ('correct_out_of_time', 'onset_possible_only'):
                    select(rx['rows'], 4).update(received_ns=stop, error_ns=int(outcome == 'onset_possible_only'))
                p = metrics((plan, pred, labels, rx))['phases'][3]
                self.assertEqual([k for k in audit.OUTCOMES if p[k]], [outcome])
                self.assertEqual(p['empty_window'], int(outcome == 'no_singleton'))

    def test_no_receipts_means_no_time_credit(self):
        parts = make([interval(3)])
        parts[-1].update(clock='unverified', rows=[])
        m = metrics(parts)
        p = m['phases'][3]
        self.assertEqual(m['missing_receipts'], m['requests'])
        self.assertEqual((p['correct_unconfirmed'], p['request_upper'], p['onset_upper']), (1, 0, 0))

    def test_gaps_do_not_create_transitions(self):
        parts = make([interval(3, 0, 200*MS), interval(None, 200*MS, 260*MS), interval(5, 260*MS)])
        parts[2]['tasks'][0]['intervals'] = []
        a = metrics(parts)
        self.assertEqual(a['tasks_without_known_interval'], 1)
        self.assertEqual((a['unlabelled'], a['transitions'], a['cut_absent']), (1, {}, 5))
        self.assertEqual(a['receipt_absent'], 5)
        parts[2]['tasks'][1]['intervals'] = []
        a = metrics(parts)
        self.assertEqual((a['tasks_without_known_interval'], a['cut_absent']), (2, 8))

    def test_eligibility_and_counts_against_sealed_contracts(self):
        for v in ('105', '107'):
            parts = fixture(v)
            parts[2]['origin'] = 'external'
            for clock in ('replay', 'receiver', 'unverified'):
                parts[3]['clock'] = clock
                r = report(parts)
                self.assertEqual(r['status'], 'descriptive_only')
                self.assertNotIn(b'pseudonym', ex.pack(r))
                base = ex.score(*args(parts))
                for kind in ('autonomous_incident', 'routine'):
                    for mode in parts[0]['models']:
                        comp = r['external_candidates'][kind][mode]
                        actual = base['external_candidates'][kind][mode]
                        self.assertEqual(comp['tasks'], int(clock == 'receiver'))
                        self.assertEqual(comp['requests'], actual['requests'])
                        for i, p in enumerate(comp['phases']):
                            self.assertEqual(p['known_cuts'], actual['cut'][i]['n'])
                            for k in ('correct', 'unknown', 'wrong'):
                                key = 'uncertain' if k == 'unknown' else k
                                self.assertEqual(p[k + '_at_receipt'], actual['receipt'][i][key])

    def test_validation_preserved(self):
        parts = fixture('107')
        inputs = args(parts)
        for i in (1, 3, 5, 7):
            with self.assertRaises(ValueError):
                audit.score(*inputs[:i], '0'*64, *inputs[i+1:])
        parts[-1]['rows'].pop(0)
        with self.assertRaisesRegex(ValueError, 'incomplete packet'):
            report(parts)
        parts[1]['rows'].pop()
        with self.assertRaisesRegex(ValueError, 'incomplete stream'):
            report(parts)

    def test_isolated_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            inputs = args(fixture('107'))
            for i in range(0, len(inputs), 2):
                path = Path(folder) / f'{i}.json'
                path.write_bytes(inputs[i])
                inputs[i] = str(path)
            run = subprocess.run([sys.executable, '-I', '-B', str(Path(audit.__file__).resolve()), *inputs],
                                 capture_output=True, check=True, text=True)
            self.assertEqual(json.loads(run.stdout), report(fixture('107')))


if __name__ == '__main__':
    unittest.main()
