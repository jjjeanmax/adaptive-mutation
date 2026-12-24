"""Fictitious paired records. Never reads or writes an experimental archive."""
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import matched115 as m
from test_matched114 import sample, parameters
from test_external105 import sealed, interval, receipt, evaluate, fake
from external105 import STEP, LIMIT, parse


def score(parts):
    return m.score(*parameters(*parts))


def total(parts):
    return score(parts)['models']['agree']['total']


def phases(parts, intervals):
    parts[2]['tasks'][1]['intervals'] = intervals
    parts[4]['labels_sha256'] = sealed(parts[2])[1]


def arrive(parts, at, error=0):
    for row in parts[3]['rows']:
        if row['tick'] == 5:
            row.update(received_ns=at, error_ns=error)


def answer(parts, value):
    for packet in parts[1]['rows']:
        if packet['tick'] == 5 and packet['task'].startswith('b'):
            packet['responses'][0][1] = value
            packet['responses'][0][2] = 'uncertain' if value == 6 else 'observed'
    parts[3].update(receipt(parts[1]), clock='receiver')


class Pairs(unittest.TestCase):
    def test_isolated_cli_both_formats(self):
        for version in ('105', '107'):
            parts = sample(version)
            args = [sys.executable, '-I', '-B', str(Path(m.__file__))]
            with tempfile.TemporaryDirectory() as d:
                for i, data in enumerate(parts):
                    file = Path(d) / str(i)
                    raw, pin = sealed(data)
                    file.write_bytes(raw)
                    args.extend([str(file), pin])
                raw_out = subprocess.check_output(args, cwd=d)
            self.assertNotIn(b'pseudonym', raw_out)
            self.assertNotIn(fake('case').encode(), raw_out)
            r = parse(raw_out)
            self.assertEqual(r, score(parts))
            self.assertEqual((r['status'], r['eligible']), ('descriptive_only', 1))
            for mode in r['models'].values():
                self.assertEqual(mode['total']['both_correct_receipt'], 1)
                self.assertEqual(mode['phases'][2]['event']['both_on_time'], 1)
                self.assertEqual(mode['request']['cases_all_planned_timely'], 1)

    def test_cut_correct_but_receipt_wrong(self):
        parts = sample()
        phases(parts, [interval(2, 0, 225000000), interval(3, 225000000)])
        t = total(parts)
        self.assertEqual(t['cut'], {'correct/correct': 1})
        self.assertEqual(t['receipt'], {'correct/wrong': 1})
        self.assertEqual(t['incident']['continuity'], {'interrupted': 1})
        self.assertEqual(t['request']['late'], 1)
        self.assertEqual(t['either_wrong_receipt'], 1)
        self.assertEqual(t['either_wrong_cut'], 0)
        e = evaluate(*parts[:4])['external_candidates']['autonomous_incident']['agree']
        self.assertEqual(e['receipt'][3]['wrong'], 3)

    def test_receipt_correct_but_cut_wrong(self):
        parts = sample()
        phases(parts, [interval(2, 0, 225000000), interval(3, 225000000)])
        answer(parts, 3)
        t = total(parts)
        self.assertEqual(t['receipt'], {'correct/correct': 1})
        self.assertEqual(t['cut'], {'correct/wrong': 1})
        self.assertEqual(t['event']['not_both_correct_cut'], 1)
        self.assertEqual(t['incident']['receipt_phase'], {'3': 1})

    def test_reentry_does_not_restore_timeliness(self):
        parts = sample()
        phases(parts, [interval(2, 0, 220000000), interval(3, 220000000, 245000000),
                       interval(2, 245000000)])
        t = total(parts)
        self.assertEqual(t['both_correct_receipt'], 1)
        self.assertEqual(t['both_correct_cut'], 1)
        self.assertEqual(t['both_continuous'], 0)
        self.assertEqual(t['request']['both_on_time'], 0)

    def test_exact_end_is_exclusive(self):
        for at in (4*STEP, 5*STEP):
            parts = sample()
            phases(parts, [interval(2, 0, at), interval(4, at)])
            t = total(parts)
            self.assertEqual(t['either_wrong_receipt'], 1)
            self.assertEqual(t['both_correct_cut'], 1)
            self.assertEqual(t['event']['late'], 1)

    def test_deadlines_from_event_and_request(self):
        parts = sample(at=1)
        arrive(parts, LIMIT + 1)
        self.assertEqual(total(parts)['event']['both_on_time'], 1)
        arrive(parts, LIMIT + 2)
        t = total(parts)
        self.assertEqual(t['event']['late'], 1)
        self.assertEqual(t['request']['both_on_time'], 1)
        self.assertEqual(t['both_correct_receipt'], 1)
        arrive(parts, LIMIT + 1, 1)
        self.assertEqual(total(parts)['event']['clock_boundary'], 1)
        self.assertEqual(m.deadline((LIMIT, LIMIT), 0, 2*LIMIT, 2*LIMIT), 'on_time')
        self.assertEqual(m.deadline((LIMIT, LIMIT+1), 0, 2*LIMIT, 2*LIMIT), 'clock_boundary')

    def test_boundary_uncertainty(self):
        parts = sample()
        phases(parts, [interval(2, 0, 5*STEP, right=1), interval(3, 5*STEP, left=1)])
        t = total(parts)
        self.assertEqual(t['receipt'], {'correct/boundary': 1})
        self.assertEqual(t['event']['clock_boundary'], 1)
        self.assertEqual(t['both_correct_receipt'] + t['either_wrong_receipt'], 0)

    def test_receipt_horizon(self):
        parts = sample()
        arrive(parts, 7*STEP)
        t = total(parts)
        self.assertEqual(t['receipt'], {'beyond/beyond': 1})
        self.assertEqual(t['request']['late'], 1)
        arrive(parts, 7*STEP - 1, 1)
        t = total(parts)
        self.assertEqual(t['request']['clock_boundary'], 1)
        self.assertEqual(t['receipt'], {'boundary/boundary': 1})

    def test_missing_and_unknown_separate(self):
        parts = sample()
        answer(parts, 6)
        self.assertEqual(total(parts)['receipt'], {'correct/uncertain': 1})
        answer(parts, 4)
        parts[3]['rows'] = [x for x in parts[3]['rows'] if x['tick'] != 5]
        t = total(parts)
        self.assertEqual(t['either_wrong_cut'], 1)
        self.assertEqual(t['either_wrong_receipt'], 0)
        self.assertEqual(t['receipt'], {'missing/missing': 1})

    def test_no_truth_at_delivery(self):
        parts = sample()
        phases(parts, [interval(2, 0, 220000000), interval(None, 220000000)])
        t = total(parts)
        self.assertEqual(t['receipt'], {'correct/absent': 1})
        self.assertEqual(t['request']['late'], 1)

    def test_no_credit_for_q0_or_unverified_incident(self):
        parts = sample()
        phases(parts, [interval(0)])
        r = score(parts)
        self.assertEqual(r['excluded'], {'incident_0': 1})
        self.assertEqual((r['eligible'], r['cases'], r['cases_with_exclusions']), (0, 0, 1))
        self.assertEqual(r['models']['agree']['event']['cases_all_planned_timely'], 0)
        parts[3]['clock'] = 'replay'
        self.assertEqual(score(parts)['excluded'], {'unverified': 1})

    def test_event_to_cut_continuity_required(self):
        parts = sample()
        phases(parts, [interval(2, 0, 160000000), interval(3, 160000000, 165000000),
                       interval(2, 165000000)])
        self.assertEqual(score(parts)['excluded'], {'incident_crossed': 1})

    def test_mismatch_and_reuse(self):
        parts = sample()
        pair = parts[4]['pairs'][0]
        pair['incident']['operation_sha256'] = fake('other')
        with self.assertRaises(ValueError):
            score(parts)
        pair['incident']['operation_sha256'] = pair['routine']['operation_sha256']
        parts[4]['pairs'].append(deepcopy(pair))
        with self.assertRaises(ValueError):
            score(parts)

    def test_incomplete_case(self):
        p, a, l, r, k = sample()
        duplicate = deepcopy(k['pairs'][0])
        for old, new, side in (('a', 'x', 'routine'), ('b', 'y', 'incident')):
            duplicate[side]['task'] = new*12
            for rows in (p['tasks'], a['rows'], l['tasks']):
                rows.extend([dict(row, task=new*12) for row in rows if row['task'] == old*12])
        k['pairs'].append(duplicate)
        for obj in (a, l, k):
            obj['plan_sha256'] = sealed(p)[1]
        l['tasks'][-1]['review'] = 'disputed'
        k['labels_sha256'] = sealed(l)[1]
        r.update(receipt(a), clock='receiver')
        result = score((p, a, l, r, k))
        self.assertEqual((result['planned'], result['eligible'], result['cases']), (2, 1, 1))
        self.assertEqual(result['models']['agree']['event'],
                         dict(cases_all_eligible_timely=1, cases_all_planned_timely=0))


if __name__ == '__main__':
    unittest.main()
