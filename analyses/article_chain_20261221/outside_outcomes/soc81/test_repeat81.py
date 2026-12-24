"""Synthetic GUIDE observations and consistency checks on published aggregates only."""
from itertools import permutations
import json
import unittest

import repeat81 as study
from workflow_phase_review import task_repeat_evidence as rep


CASE = (4, 17)
USER = ('User', 'shared')
FIRST = (CASE, 1, 1, 10, USER)


class Prefix(unittest.TestCase):
    def test_incomplete_case_never_groups_rows_with_the_same_missing_key(self):
        for key in (None, '', '12', (), (1,), (1, 2, 3), [1, 2], (None, 7), (0, None),
                    ('', 7), ('org', ' '), (True, 7), (1, False), (1.0, 7)):
            rows = [(key, 1, 1, 10, USER), (key, 2, 2, 11, USER)]
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    rep.at_cut(key, rows, 3)
                with self.assertRaises(ValueError):
                    rep.at_cut(key, [], 3)

    def test_numeric_aliases_cannot_impersonate_visible_case_identifiers(self):
        key = (1, 0)
        first = (key, 1, 1, 10, USER)
        for other in ((True, 0), (1, False), (1.0, 0), (1, 0.0), ('1', 0)):
            rows = [first, (other, 2, 2, 11, USER)]
            self.assertEqual(rep.at_cut(key, rows, 2), rep.Repeat(False, rep.NONE))
            with self.assertRaises(ValueError):
                rep.at_cut(key, rows, 3)
        for valid in ((0, 0), ('org', 'case'), (1, 'case')):
            rows = [(valid, 1, 1, 10, USER), (valid, 2, 2, 11, USER)]
            self.assertEqual(rep.at_cut(valid, rows, 3), rep.Repeat(True, rep.SAME))

    def test_strict_cut_and_foreign_receipts(self):
        rows = [FIRST, (CASE, 2, 2, 11, USER)]
        self.assertIsNone(rep.at_cut(CASE, rows, 1))
        self.assertEqual(rep.at_cut(CASE, rows, 2), rep.Repeat(False, rep.NONE))
        self.assertEqual(rep.at_cut(CASE, rows, 3), rep.Repeat(True, rep.SAME))
        for key in ((3, 17), (4, 18)):
            foreign = (key, 3, 3, 12, USER)
            self.assertEqual(rep.at_cut(CASE, rows + [foreign], 3), rep.at_cut(CASE, rows, 3))
            with self.assertRaises(ValueError):
                rep.at_cut(CASE, rows + [foreign], 4)

    def test_all_tied_rows_define_the_initial_set(self):
        rows = [FIRST, (CASE, 1, 2, 11, ('File', 'another')),
                (CASE, 2, 2, 12, USER), (CASE, 3, 3, 11, USER)]
        for order in permutations(rows):
            self.assertEqual(rep.at_cut(CASE, order, 3), rep.Repeat(False, rep.NONE))
            self.assertEqual(rep.at_cut(CASE, order, 4), rep.Repeat(True, rep.NONE))
            later = (CASE, 4, 3, 12, ('File', 'another'))
            self.assertEqual(rep.at_cut(CASE, [later, *order], 5), rep.Repeat(True, rep.SAME))
        with self.assertRaises(ValueError):
            rep.compare([], [])

    def test_typed_aliases_and_duplicates_never_vote(self):
        rows = [FIRST, (CASE, 2, 2, 11, None), (CASE, 2, 2, 11, ('File', 'shared')),
                (CASE, 3, 2, 11, ('User', 'different')), (CASE, 4, 2, 11, USER)]
        for cutoff, state in ((3, rep.NO_KEYS), (4, rep.DIFFERENT), (5, rep.SAME)):
            for batch in (rows, rows[::-1], rows[:4] * 5 + rows):
                result = rep.at_cut(CASE, batch, cutoff)
                self.assertEqual(result, rep.Repeat(True, state))
                self.assertTrue(result.detector)
                self.assertEqual(result.availability, min(state, 2))
        self.assertEqual(rep.at_cut(CASE, rows, 5, excluded={USER}).relation, rep.NO_KEYS)
        self.assertEqual(rep.at_cut(CASE, rows, 5, excluded={('File','shared')}).relation, rep.SAME)

    def test_invalid_times_and_incomplete_bindings(self):
        for stamp in (-1, 1.0, False, None):
            with self.assertRaises(ValueError):
                rep.at_cut(CASE, [FIRST], stamp)
            with self.assertRaises(ValueError):
                rep.at_cut(CASE, [(CASE, stamp, 1, 10, USER)], 3)
        for value in (None, '', ' ', False):
            for fields in ((value, 11, USER), (2, value, USER), (2, 11, (value, 'alias')),
                           (2, 11, ('User', value)), (2, 11, ('User',))):
                with self.assertRaises(ValueError):
                    rep.at_cut(CASE, [FIRST, (CASE, 2, *fields)], 3)


class Study(unittest.TestCase):
    def test_alias_filter_uses_distinct_fit_organizations_and_wrong_type_only(self):
        header = ('OrgId,IncidentId,AlertId,Timestamp,IncidentGrade,Category,DetectorId,'
                  'AlertTitle,MitreTechniques,EntityType,EvidenceRole,AccountObjectId,'
                  'DeviceId,NetworkMessageId,Sha256')

        def line(org, kind, value, alert=1, stamp='00:00:00.000'):
            return (f'{org},17,{alert},2026-01-01T{stamp}Z,TruePositive,C,{alert},'
                    f'T,M,{kind},R,{value},,,')

        rows = [line(0, 'File', 'shared'), line(1, 'File', 'shared'),
                line(1, 'File', 'ordinary'), line(1, 'File', 'ordinary'),
                line(3, 'File', 'ordinary'), line(2, 'User', 'ordinary'),
                line(4, 'User', 'shared'), line(4, 'User', 'shared', 2, '00:05:00.000'),
                line(4, 'User', 'ordinary', 3, '01:00:00.000')]
        results = []
        for batch in (rows, rows[::-1]):
            cases, first, _, excluded, n = study.read([header, *batch])
            self.assertEqual(n, len(rows))
            # The User field is not part of a File observation.
            self.assertEqual(len(cases[1, 17]), 1)
            self.assertEqual(excluded, {USER})
            desc, features = study.prefixes(cases, first, excluded)
            results.append((desc, features))
            self.assertEqual(len(desc[CASE]), 1)
            self.assertEqual(features['5'][CASE], rep.Repeat(False, rep.NONE))
            self.assertEqual(features['60'][CASE], rep.Repeat(True, rep.NO_KEYS))
            self.assertEqual(features['raw'][CASE], rep.Repeat(True, rep.SAME))
        self.assertEqual(*results)

    def test_all_window_boundaries_in_microseconds(self):
        def row(at, alert):
            return (at, alert, ('C', str(alert), 'T', 'M', 'User', 'R'), USER)
        for minutes in (5, 60, 1440):
            for delta in (-1, 0, 1):
                rows = {row(7, 1), row(7 + minutes * 60_000_000 + delta, 2)}
                _, windows = study.prefixes({CASE: rows}, {CASE: 7}, set())
                expected = rep.SAME if delta < 0 else rep.NONE
                self.assertEqual(windows[str(minutes)][CASE].relation, expected)

    def test_exact_thresholds_and_sparse_fallback(self):
        keys = {(4, i): i for i in (0, 19, 20)}
        fallback = {k: (1, 2, False) for k in keys}
        forecasts = study.base.estimate(keys, {19: (0, 19), 20: (19, 20)}, 20, fallback)
        self.assertEqual(forecasts, {**fallback, (4, 20): (19, 20, True)})
        forecasts[4, 19] = (1, 20, True)
        grades = {(4, 0): 1, (4, 19): 0, (4, 20): 1}
        score = study.base.metrics(grades, forecasts, fallback)
        self.assertEqual(score['correct_half'], 3)
        self.assertEqual(score['decisions'], {'tp': [1, 0, 1], 'bp': [1, 0, 0]})
        self.assertEqual(study.transition(grades, forecasts, fallback)['tp'][0], [0, 0, 1])

    def test_validation_labels_cannot_change_training_or_test_estimates(self):
        # 20 comparable BP with a different object, 5 TP with the same object.
        # The latter cell is too small, so its score falls back to 5/25.
        grades = {(i//10, i): int(i >= 20) for i in range(25)}
        grades.update({(3, 25): 1, (4, 26): 0})
        desc = {k: ('common',) for k in grades}
        features = {k: rep.Repeat(True, rep.DIFFERENT if k[1] < 20 else rep.SAME)
                    for k in grades}
        def summarize():
            return study.summarize(grades, desc, {'60': features})['windows']['60']['models']
        scores = summarize()
        self.assertEqual(scores['relation']['control']['brier'], 0.64)
        self.assertEqual(scores['relation']['test']['brier'], 0.04)
        self.assertEqual(scores['relation']['test']['direct'], 0)
        grades[3, 25] = 0
        updated = summarize()
        for name in scores:
            self.assertEqual(scores[name]['test'], updated[name]['test'])

    def test_published_windows_and_population(self):
        saved = json.loads(study.OUTPUT.read_bytes())
        prior = json.loads(study.base.FILE.read_bytes())
        self.assertEqual(saved['sha256'], prior['sha256'])
        self.assertIn(saved['sha256'], (study.HERE/'PLAN.md').read_text(encoding='utf-8'))
        self.assertEqual((saved['rows'], saved['cases']), (4147992, 303220))
        self.assertEqual(sum(saved['grades'].values()), saved['cases'])
        self.assertEqual(saved['mixed']['pairs'], 3671)
        self.assertEqual(saved['mixed'], prior['counts']['base'])
        self.assertEqual(study.HORIZONS, (60, 5, 1440))
        self.assertEqual(set(saved['windows']), {'5', '60', '1440', 'raw'})
        self.assertEqual(saved['excluded_alias_counts'],
                         dict(User=1, Machine=1, MailMessage=1, File=599))
        for side in ('control', 'test'):
            baseline = saved['baseline'][side]
            self.assertEqual(baseline, prior['scores']['base'][side])
            counts = prior['parts'][side]['grades']
            self.assertEqual(baseline['n'], counts[study.BP] + counts[study.TP])
            for window in saved['windows'].values():
                states = window['states'][side]
                models = window['models']
                self.assertEqual(set(models), {'another_alert','detector','availability','relation'})
                for label, grade in (('tp', study.TP), ('bp', study.BP)):
                    self.assertEqual(sum(states[label]), counts[grade])
                for name, first in (('new_detector', 1), ('comparable', 2)):
                    size = sum(sum(v[first:]) for v in states.values())
                    for metrics in window['subsets'][name][side].values():
                        self.assertEqual(metrics['n'], size)
                for name, model in models.items():
                    score = model[side]
                    self.assertLessEqual(window['groups'][name]['pairs'], saved['mixed']['pairs'])
                    self.assertEqual(score['n'], baseline['n'])
                    self.assertEqual(score['correct_half'] - baseline['correct_half'],
                                     score['gain'] - score['loss'])
                    bins = score['bins']
                    self.assertEqual(len(bins), 10)
                    self.assertEqual(sum(n for n, _, _ in bins), score['n'])
                    self.assertEqual(sum(t for _, t, _ in bins), counts[study.TP])
                    self.assertAlmostEqual(sum(abs(p-t) for _, t, p in bins)/score['n'],
                                           score['ece'], 10)
                full = models['relation'][side]
                for name, pair in window['paired'].items():
                    control = baseline if name == 'base' else models[name][side]
                    for label, matrix in pair[side]['full_to_control'].items():
                        self.assertEqual(list(map(sum, matrix)), full['decisions'][label])
                        self.assertEqual(list(map(sum, zip(*matrix))), control['decisions'][label])

    def test_prespecified_joint_criterion_is_not_met(self):
        saved = json.loads(study.OUTPUT.read_bytes())
        primary = saved['windows']['60']
        self.assertEqual(primary['groups']['relation']['pairs'], 3651)
        scores = primary['models']
        for side in ('control', 'test'):
            for name in ('detector', 'availability'):
                self.assertGreater(scores['relation'][side]['brier'], scores[name][side]['brier'])
                self.assertLess(scores['relation'][side]['ece'], scores[name][side]['ece'])
        self.assertFalse(saved['improves_both_on_both'])


if __name__ == '__main__':
    unittest.main()
