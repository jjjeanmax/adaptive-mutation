"""Tests for joint/intake33_check.py (message 03 of Codex, series intake33).

Run from analyses/claude_validation/article3:

    python -B -m unittest tests.test_joint_intake33 -v

The series is added to main after the base of this branch.  It is looked for in the
checkout named by the environment variable CV_MAIN_ROOT and then in this repository.
Without it the class that reads the series is skipped with a message.  A skip is not a pass.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import intake33_check as J  # noqa: E402
from common import paths, phase_set_policy as P  # noqa: E402

FOLDER = paths.closed_loop_series(J.SERIES)
HAVE = FOLDER is not None and (FOLDER / 'handoff.py').is_file()
CODEX_MODULES = ('choice', 'handoff', 'audit', 'adapter', 'transfer', 'observe', 'hypotheses_v3', 'run_pilot')


def codex_modules_loaded_in_a_fresh_interpreter(run_build):
    """Names of Codex's modules found in sys.modules of a NEW interpreter that only imports (and,
    if asked, runs) joint.intake33_check.  The check is done in a separate process on purpose:
    other test modules of this directory legitimately import the code of the series they test."""
    article = Path(__file__).resolve().parents[1]
    code = ("import sys; sys.dont_write_bytecode = True; sys.path.insert(0, sys.argv[1]);"
            "from joint import intake33_check as J;"
            + ("J.build();" if run_build else "")
            + "print(','.join(n for n in sys.argv[2].split(',') if n in sys.modules))")
    done = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", code, str(article), ",".join(CODEX_MODULES)],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    if done.returncode != 0:
        raise AssertionError(done.stderr[-2000:])
    return [n for n in done.stdout.strip().split(",") if n]


def tree_state(folder):
    """Digest of every file of the series and the list of cache folders next to it."""
    files = {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in sorted(folder.rglob('*')) if p.is_file()}
    caches = sorted(p.relative_to(folder.parent).as_posix() for p in folder.parent.rglob('__pycache__'))
    return files, caches


class Rules(unittest.TestCase):
    def test_set_key(self):
        self.assertEqual(J.set_key(['q0', 'q3']), 'q0+q3')
        self.assertEqual(J.set_key(['q4']), 'q4')
        self.assertEqual(J.set_key(list(P.PHASES)), 'all_six')

    def test_planned_role(self):
        self.assertEqual(J.role_of('routine', 'copy'), 'q0')
        self.assertEqual(J.role_of('case', 'index'), 'q1')
        self.assertEqual(J.role_of('case', 'copy'), 'q5')
        for mode, service in (('other', 'copy'), ('case', '')):
            with self.assertRaises(ValueError):
                J.role_of(mode, service)

    def test_twice_median_stays_an_integer(self):
        self.assertEqual(J.twice_median([3, 1, 2]), 4)
        self.assertEqual(J.twice_median([4, 1, 2, 3]), 5)

    def test_proposal_counts_on_a_small_stream(self):
        table = {policy: {'h': {'q0': 'a0', 'q1': 'aS', 'q2': 'a0', 'q0+q1': 'a0', 'q0+q2': 'a0',
                                'all_six': 'a0', 'q3': 'a0', 'q4': 'a0', 'q5': 'a0'}}
                 for policy in J.POLICIES}
        rows = [dict(node='observed', phases=['q0', 'q1'], timely=True),
                dict(node='observed', phases=['q0', 'q2'], timely=True),
                dict(node='observed_mtd', phases=list(P.PHASES), timely=False)]
        cell = J.count_proposals(rows, ['h'], table)['Pstate']['h']
        self.assertEqual((cell['rows'], cell['codex_keep'], cell['rule_d_keep']), (3, 3, 3))
        self.assertEqual(cell['variant_b_changed_rows'], 1)
        self.assertEqual(cell['variant_b_actions'], {'a0': 2, 'aS': 1})
        self.assertEqual(cell['rule_d_reasons'], {P.REASON_LATE: 1, P.REASON_REGULAR: 1, P.REASON_UNANIMOUS: 1})
        self.assertEqual(cell['by_node']['observed_mtd']['variant_b_changed_rows'], 0)

    def test_no_module_of_the_estimator_side_is_imported_here(self):
        self.assertEqual(codex_modules_loaded_in_a_fresh_interpreter(run_build=False), [])


@unittest.skipUnless(HAVE, 'series intake33 is not available: set CV_MAIN_ROOT to a checkout of main')
class Series(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = tree_state(FOLDER)
        cls.result = J.build()
        cls.after = tree_state(FOLDER)

    def test_series_is_not_modified_and_no_cache_is_left(self):
        self.assertEqual(self.before, self.after)
        self.assertEqual(self.after[1], [])
        self.assertEqual(codex_modules_loaded_in_a_fresh_interpreter(run_build=True), [])

    def test_export_equals_message_and_is_stable(self):
        h = self.result['handoff']
        self.assertEqual(h['sha256'], J.EXPECTED_SHA256)
        self.assertTrue(h['equals_message'] and h['second_run_identical'] and h['traced_run_identical'])
        self.assertEqual((h['lines'], h['rows_with_exactly_the_declared_fields']), (11520, 11520))
        self.assertEqual(h['rows_per_node'], dict(observed=5760, observed_mtd=5760))
        self.assertEqual(h['fields'], sorted(J.STREAM_FIELDS))

    def test_export_reads_only_index_issued_and_received(self):
        expected = sorted(f'{node}/{name}' for node in J.NODES
                          for name in ('index.json', 'issued.jsonl', 'received.jsonl'))
        self.assertEqual(self.result['handoff']['node_files_opened'], expected)

    def test_phase_sets(self):
        s = self.result['phase_sets']
        self.assertEqual((s['rows'], s['rows_with_regular_role'], s['rows_timely'], s['rows_late_with_all_six'],
                          s['rows_timely_with_two_phases']), (11520, 11520, 11512, 8, 11512))
        self.assertEqual(s['by_node']['observed'], {f'q0+q{j}': 1152 for j in range(1, 6)})
        self.assertEqual(s['by_node']['observed_mtd'], {'all_six': 8, 'q0+q1': 1150, 'q0+q2': 1151,
                                                        'q0+q3': 1150, 'q0+q4': 1151, 'q0+q5': 1150})

    def test_both_policies_keep_the_configuration_in_every_row_for_every_history(self):
        self.assertEqual(len(self.result['choice']['histories']), 7)
        for policy in J.POLICIES:
            for history in self.result['choice']['histories']:
                cell = self.result['proposals'][policy][history]
                self.assertEqual((cell['rows'], cell['codex_keep'], cell['rule_d_keep'], cell['rule_d_equals_codex']),
                                 (11520, 11520, 11520, 11520), (policy, history))
                reasons = cell['rule_d_reasons']
                changed = cell['variant_b_changed_rows']
                self.assertEqual((reasons[P.REASON_LATE], reasons.get(P.REASON_REGULAR, 0),
                                  reasons.get(P.REASON_UNANIMOUS, 0)), (8, changed, 11512 - changed), (policy, history))
                self.assertEqual(sum(reasons.values()), 11520)
                self.assertEqual(sum(cell['variant_b_actions'].values()), 11520)

    def test_rows_changed_by_the_sensitivity_variant(self):
        changed = {policy: {history: cell['variant_b_changed_rows'] for history, cell in by_history.items()}
                   for policy, by_history in self.result['proposals'].items()}
        self.assertEqual(changed['PI_phase'], dict(both=9209, reverse=9209, endpoint=4605, binding=9210,
                                                   use_binding=4605, acquire_endpoint=9210, none=0))
        self.assertEqual(set(changed['Pstate'].values()), {11512})

    def test_no_common_identifier_with_the_recorded_series(self):
        ids = self.result['identifiers']
        self.assertEqual((ids['stream']['session'], ids['stream']['task'], ids['stream']['operation']),
                         (2880, 5760, 11520))
        for name in J.RECORDED:
            cell = ids['recorded'][name]
            if cell is None:
                self.skipTest(f'series {name} is not available')
            self.assertEqual(cell['common'], dict(session=0, task=0, operation=0), name)
            self.assertEqual(cell['common_any_identifier'], 0, name)
            self.assertIn('facts', cell['answer_fields_absent_from_stream'], name)

    def test_stream_rows_equal_the_primary_journals(self):
        d = self.result['deadline']
        for key in ('stream_rows_joined_by_operation', 'stream_at_use_equals_applied',
                    'stream_received_equals_accepted', 'stream_issued_equals_issued',
                    'stream_phases_equal_receipt_open', 'stream_timely_equals_use_before_deadline'):
            self.assertEqual(d[key], 11520, key)

    def test_deadline_counts(self):
        nodes = self.result['deadline']['by_node']
        got = {node: (c['operations'], c['late_at_use'], c['use_in_time_but_written_late'],
                      c['written_at_or_after_deadline'], c['check_in_time_but_use_late'],
                      c['issued_at_or_after_deadline'], c['tick_at_or_after_deadline'])
               for node, c in nodes.items()}
        self.assertEqual(got, dict(observed=(5760, 0, 0, 0, 0, 0, 0), observed_mtd=(5760, 8, 2, 10, 0, 4, 2)))
        self.assertEqual(len(nodes['observed_mtd']['late_operations']), 8)
        self.assertEqual(nodes['observed_mtd']['use_ns'], dict(twice_median=35534341, max=295543559))
        self.assertEqual(nodes['observed']['use_ns'], dict(twice_median=35315629, max=46078089))
        for cell in nodes.values():
            self.assertEqual(cell['open_reply_without_expiry'], 5760)
            self.assertEqual(cell['received_line_equals_issued_line'], 5760)

    def test_check_does_not_bound_the_end_of_the_write(self):
        nodes = self.result['deadline']['by_node']
        self.assertEqual(nodes['observed']['check_to_written_ns'],
                         dict(min=34472, twice_median=149177, max=412966))
        self.assertEqual(nodes['observed_mtd']['check_to_written_ns'],
                         dict(min=25348, twice_median=133102, max=129960399))

    def test_two_boundary_operations(self):
        first, second = self.result['boundary_examples']
        self.assertEqual((first['received_line'], first['launch'], first['executor']), (1022, 2, 2))
        self.assertEqual((second['received_line'], second['launch'], second['executor']), (1381, 2, 1))
        t = first['relative_ns']
        self.assertEqual((t['tick'], t['issued'], t['accepted'], t['checked'], t['applied'], t['written']),
                         (238799098, 248471707, 249910287, 249942496, 249962640, 250010170))
        self.assertEqual(first['receipt_answers']['checked'], ['q1'])
        self.assertEqual(first['receipt_answers']['open'], ['q0', 'q1'])
        self.assertTrue(first['checked_is_single_and_equals_reference'])
        t = second['relative_ns']
        self.assertEqual((t['tick'], t['issued'], t['accepted'], t['checked'], t['applied'], t['written']),
                         (9388059, 248878187, 249942128, 249969497, 249990101, 250027199))
        self.assertEqual(second['receipt_answers']['checked'], ['q0', 'q1'])
        self.assertEqual(second['receipt_answers']['open'], ['q0', 'q1'])
        self.assertEqual(second['reference_role_not_available_to_controller'], 'q0')
        for item in (first, second):
            self.assertEqual(item['issued_line'], item['received_line'])
            self.assertTrue(item['stream_row']['timely'])
            self.assertIsNotNone(item['final_cell_readback'])
            for policy in J.POLICIES:
                for history, cell in item['proposals'][policy].items():
                    available = cell['available_at_use_open']
                    self.assertEqual((available['codex'], available['rule_d']), ('a0', 'a0'), (policy, history))
                    strict = cell['open_if_the_write_had_to_meet_the_deadline']
                    self.assertEqual((strict['codex'], strict['rule_d'], strict['variant_b']), ('a0', 'a0', 'a0'))

    def test_reference_part_is_labelled_and_complete(self):
        ref = self.result['reference_role_not_available_to_controller']
        self.assertEqual(ref['label'], J.NOT_FOR_CONTROLLER)
        self.assertEqual(ref['reference_role_inside_the_set'], 11520)
        for node in J.NODES:
            self.assertEqual(ref['roles_by_node'][node], {q: 960 for q in P.PHASES})
            hint = ref['repeat_operation_hint_visible_in_stream'][node]
            self.assertEqual((hint['tasks'], hint['set_changed_and_both_regular'], hint['both_regular']), (2880, 0, 80))
        for policy in J.POLICIES:
            for history, cell in ref['against_reference'][policy].items():
                for rule in ('rule_d', 'variant_b'):
                    total = sum(sum(counts.values()) for counts in cell[rule].values())
                    self.assertEqual(total, 11520, (policy, history, rule))
                self.assertEqual(sum(c['extra'] for c in cell['rule_d'].values()), 0)
                self.assertEqual(sum(c['missed'] for c in cell['variant_b'].values()), 0)
        both = ref['against_reference']['PI_phase']['both']
        self.assertEqual(sum(c['missed'] for c in both['rule_d'].values()), 7674)
        self.assertEqual(sum(c['extra'] for c in both['variant_b'].values()), 1535)

    def test_written_json_matches_a_fresh_run(self):
        path = J.HERE / 'intake33_check.json'
        if not path.is_file():
            self.skipTest('intake33_check.json has not been written')
        stored = json.loads(path.read_bytes())
        self.assertEqual(stored, json.loads(json.dumps(self.result)))


if __name__ == '__main__':
    unittest.main()
