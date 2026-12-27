"""Regression checks for the blinded pairing, receipt boundary and later edit audit."""
import json
import unittest

import capture217b as c
import score217b as s
import score217c as edit


class Selections(unittest.TestCase):
    def test_pairing_excludes_ties_and_missing_objects_and_respects_scope(self):
        def card(t, obj=(3,), sig=(9,)):
            return t, t, sig, obj
        data = {(1, 0): card(5), (1, 1): card(3), (1, 2): card(3),
                (1, 3): card(1), (2, 0): card(1), (1, 4): card(2, ()),
                (1, 5): card(4, (4,)), (1, 6): card(4, sig=(10,))}
        self.assertEqual(c.matched(data), ([((1, 3), (1, 0))], 2, 3))

    def test_prediction_before_any_receipt_with_same_timestamp(self):
        history = [(2, (1, 100), (1,), (2,), True),
                   (3, (1, 101), (1,), (2,), False)]
        data = {(1, i): (i, i, (1,), (2,)) for i in [8, 6, 7]}
        out = c.predict(history, data, 4)
        self.assertEqual([s.exact_cell(row) for row in out.values()],
                         [(0, 0), (1, 1), (1, 2)])

    def test_remove_all_joint_leaders_after_selecting_opposite_pairs(self):
        grades = {(i, j): g for i in (0, 1, 2) for j, g in
                  enumerate(('BP', 'TP' if i < 2 else 'FP'))}
        info, mixed, trimmed = s.paired(grades, [((i, 0), (i, 1)) for i in range(3)])
        self.assertEqual((info['omitted'], trimmed), (2, []))
        self.assertEqual(mixed, [((i, 1), (i, 0)) for i in (0, 1)])
        self.assertEqual(info['ordered']['BP_FP'], 1)

    def test_two_sides_must_be_correct_and_definite(self):
        a, b = (1, 0), (1, 1)
        yes, no, gap = (edit.vote(n, 20) for n in (20, 0, 10))
        outcomes = s.both([(a, b)], {a: (yes, no, yes, yes), b: (no, yes, yes, gap)})
        for tag, result in zip(c.NAMES, ('correct', 'reverse', 'same', 'uncertain')):
            self.assertEqual(outcomes['results'][tag]['stable'], {result: 1})

    def test_probability_aggregation(self):
        z = s.risks({(0, True, 1, 1): 3, (1, False, 1, 2): 1})
        self.assertEqual((z['forced_correct'], z['n'], z['orgs']), (3, 4, 2))
        self.assertEqual((z['brier'], z['macro_brier'], z['ece']),
                         (1/16, 1/8, 1/8))
        self.assertEqual(z['bins'][9]['n'], 3)
        self.assertIsNone(s.risks({}))

    def test_unseen_object_does_not_mean_no_object(self):
        self.assertEqual(edit.resolve((20, 20), (0, 0), True), (2, 2, 3, 2))
        self.assertEqual(edit.resolve((20, 20), (0, 0), False), (2, 2, 2, 2))


def load(name):
    return json.loads((c.HERE/name).read_bytes())


class ArchivedComparisons(unittest.TestCase):
    def test_selection_against_independent_reader(self):
        a, b = load('check217b.json'), load('score217b.json')
        lock = load('sealed217b.json')
        self.assertEqual(a['target']['overlapping_cases'], 0)
        self.assertEqual(a['target_grades'], b['cases'])
        self.assertEqual(sum(b['cases'].values()), lock['cases'])
        self.assertEqual(lock['orgs'], a['target']['organizations'])
        self.assertEqual(2*lock['pairs']+lock['unpaired']+lock['ties']+
                         lock['missing_objects'], lock['cases'])
        for key, name in [('all', 'mixed'), ('without_leaders', 'remaining')]:
            self.assertEqual(a['composition'][key]['opposite'], b['composition'][name])
        self.assertEqual(a['composition']['all']['ordered_grades'], b['composition']['ordered'])

    def test_replay_preserves_locked_baselines_and_no_phase_claims(self):
        b, d = load('score217b.json'), load('score217c.json')
        for record in (b, d):
            self.assertIsNone(record['phase_accuracy'])
            self.assertIsNone(record['receipt_time'])
            self.assertFalse(record['passed'])
        for lag in ('1', '7'):
            x, y = b['lag'][lag], d['lag'][lag]
            self.assertEqual(sum(y['support'].values()), sum(b['cases'].values()))
            for variant, name in [('local', 'local'), ('original', 'adaptive')]:
                for grade, row in y['cases'][variant].items():
                    old = x['methods'][name]['tables']['stable'][grade]
                    self.assertEqual({k: old.get(k, 0) for k in s.CODES[1:]},
                                     {k: row.get(k, 0) for k in s.CODES[1:]})
                for k, key in [('matched', 'pairs'), ('trimmed', 'without_leaders')]:
                    self.assertEqual(y[k][variant], x[key]['results'][name]['stable'])
            for grade, n in b['cases'].items():
                before = y['cases']['original'][grade]
                after = y['cases']['one'][grade]
                self.assertEqual(sum(after.values()), n)
                self.assertEqual(after['uncertain']-before['uncertain'],
                                 sum(y['withdrawn'][grade].values()))
            for variant in edit.RULES:
                self.assertEqual(sum(y['matched'][variant].values()), b['composition']['mixed'])
                self.assertEqual(y['matched'][variant].get('correct', 0), 0)
