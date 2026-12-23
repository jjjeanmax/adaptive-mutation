"""Tests for crosscheck/inputs.py, grid.py, fuzz.py, edges.py and seed_effect.py.

The audited functions are imported read-only. The default run repeats the fast
parts and the reduced variants (about 40 s in total) and compares them with the
stored JSON; the long variants are repeated only on request:

    python -B crosscheck/grid.py --full --write      # 3 326 400 inputs, 10-15 minutes
    python -B crosscheck/fuzz.py --full --write      # 600 000 inputs, 2-5 minutes

For the long variants the tests check the stored numbers for internal consistency.
"""
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
ARTICLE = Path(__file__).resolve().parents[1]
CROSS = ARTICLE / 'crosscheck'
sys.path.insert(0, str(CROSS))
import inputs  # noqa: E402

try:
    AUDITED = inputs.Audited()
except Exception:          # the audited tree is absent in a bare checkout
    AUDITED = None

import edges  # noqa: E402
import fuzz  # noqa: E402
import grid  # noqa: E402
import seed_effect  # noqa: E402


def stored(name):
    return json.loads((CROSS / name).read_text(encoding='utf-8'))


def plain(obj):
    return json.loads(json.dumps(obj, sort_keys=True))


class Builders(unittest.TestCase):
    def test_states_of_the_instruction(self):
        for state, (grant, target, box) in inputs.STATES.items():
            expected = ('conflict' if target != box else 'absent' if grant is None
                        else 'match' if grant == target else 'different')
            self.assertEqual(state, expected)

    def test_three_messages_in_order(self):
        recs = inputs.records('different', 'se', 'e', inputs.service(*inputs.BASE['q1']))
        self.assertEqual([r['peer'] for r in recs], ['source', 'service', 'recorder'])
        self.assertTrue(all(a['arrived'] <= b['sent'] for a, b in zip(recs, recs[1:])))
        self.assertLess(recs[-1]['arrived'], inputs.TICK)
        answer = recs[1]['reply']['answer']
        self.assertEqual(answer['history'], [['use', 's', 200], ['advertise', 'e', 200]])
        self.assertEqual(answer['refresh'], [['e', 200]])

    def test_secondary_variants_and_features(self):
        self.assertIsNone(inputs.secondary('null'))
        self.assertEqual(inputs.secondary('empty'), [])
        swapped = inputs.secondary('swapped')
        self.assertIn('stored_digest', swapped[0])
        self.assertNotIn('stored_digest', swapped[1])
        self.assertEqual(inputs.features(inputs.service(*inputs.BASE['q4'])), (True, False))
        self.assertEqual(inputs.features(inputs.service(*inputs.BASE['q5'])), (False, True))
        self.assertEqual(inputs.features(inputs.service(*inputs.BASE['q3'])), (False, False))
        self.assertEqual(inputs.features(inputs.service(*inputs.BASE['q1'])), (False, False))

    def test_route_variants_change_the_reply_only(self):
        same = inputs.service('edge', 'store', None, ['items'], ['entry'], None, 'same', 'null')
        self.assertEqual({k: same['reply'][k] for k in ('src', 'dst', 'channel')},
                         {k: same['request'][k] for k in ('src', 'dst', 'channel')})
        self.assertNotEqual(inputs.service('edge', 'store', None, ['items'], ['entry'], None, 'dst', 'null')['reply']['dst'],
                            'store')
        self.assertIsNotNone(inputs.service('edge', 'store', None, ['items'], ['entry'], None, 'channel',
                                            'null')['reply']['channel'])

    def test_grid_sizes(self):
        def size(g):
            return (len(g['zones']) ** 2 * 2 * len(g['fields']) * len(g['items']) * len(g['access'])
                    * len(g['routes']) * len(g['secondary']))
        self.assertEqual(size(grid.FULL), 138600)
        self.assertEqual(size(grid.FULL) * 4 * 2 * 3, 3326400)
        self.assertEqual(size(grid.REDUCED) * 24, 184320)

    def test_mutation_is_reproducible(self):
        import random
        base = inputs.records('different', 'es', 's', inputs.service(*inputs.BASE['q5']))
        a = fuzz.mutate(random.Random(5), base)
        b = fuzz.mutate(random.Random(5), base)
        self.assertEqual(a, b)
        self.assertEqual(base, inputs.records('different', 'es', 's', inputs.service(*inputs.BASE['q5'])))


@unittest.skipUnless(AUDITED, 'audited modules are not importable')
class AuditedFunctions(unittest.TestCase):
    def test_base_records_are_accepted_with_their_mechanism(self):
        for code, spec in inputs.BASE.items():
            recs = inputs.records('different', 'es', 'none', inputs.service(*spec))
            action, valid, mechanism = AUDITED.arm('phase', recs, inputs.TICK, 0)
            self.assertEqual((valid, mechanism), (True, code))
            self.assertEqual(action, AUDITED.arm('observable', recs, inputs.TICK, 0)[0])
            self.assertFalse(AUDITED.in_excluded_set(recs, inputs.TICK))

    def test_excluded_set_on_a_record_the_estimator_does_not_classify(self):
        svc = inputs.service('local', 'store', None, ['items'], ['entry'], None, 'same', 'null')
        recs = inputs.records('different', 'es', 'none', svc)
        self.assertTrue(AUDITED.in_excluded_set(recs, inputs.TICK))
        self.assertEqual(AUDITED.arm('phase', recs, inputs.TICK, 0)[0], 'a0')
        self.assertEqual(AUDITED.arm('observable', recs, inputs.TICK, 0)[0], 'aS')
        self.assertFalse(AUDITED.in_excluded_set(inputs.records('match', 'es', 'none', svc), inputs.TICK))
        swapped = inputs.service('local', 'store', None, ['content'], ['sample'], None, 'same', 'swapped')
        recs = inputs.records('different', 'es', 'none', swapped)
        self.assertTrue(AUDITED.in_excluded_set(recs, inputs.TICK))
        self.assertEqual(AUDITED.arm('observable', recs, inputs.TICK, 0)[0], 'raises:KeyError')

    def test_edges_equal_the_stored_json(self):
        fresh = plain(edges.build(AUDITED))
        self.assertEqual(fresh, stored('edges.json'))
        self.assertEqual(fresh['total'], dict(inputs=1056, one_mechanism=1056, one_mechanism_same_action=1056,
                                              one_mechanism_different_action=0))

    def test_seed_effect_equals_the_stored_json(self):
        fresh = plain(seed_effect.build(AUDITED))
        self.assertEqual(fresh, stored('seed_effect.json'))
        self.assertEqual((fresh['calls'], fresh['combinations'], fresh['combinations_with_one_action'],
                          fresh['combinations_with_several_actions']), (84000, 42, 42, 0))
        series = fresh['recorded_episodes']['series']
        self.assertEqual(series['pilot1'].get('action_depends_on_seed'), 24)
        for name in ('pilot2', 'reservation', 'contrast26'):
            self.assertNotIn('action_depends_on_seed', series[name])

    def test_probes_and_reduced_search_equal_the_stored_json(self):
        fresh = plain(fuzz.build(False, AUDITED))
        saved = stored('fuzz.json')
        for key in ('seed_probe', 'non_integer_seed', 'refresh_probe', 'timing_probe', 'reduced'):
            self.assertEqual(fresh[key], saved[key], key)
        self.assertEqual(fresh['seed_probe'], dict(checks=1440, pair_of_actions_independent_of_seed=1440,
                                                   same_action=1440))
        self.assertEqual(fresh['non_integer_seed'], dict(probes=25, rule_with_phase_raises_ValueError=25,
                                                         direct_rule_returns_an_action=25))
        c = fresh['reduced']['counts']
        self.assertEqual(c['one_mechanism_A_same'], c['one_mechanism'])
        self.assertEqual(c['condition_predicts_pair_A'], c['inputs'])
        self.assertEqual(fresh['reduced']['counterexamples'], [])

    def test_reduced_grid_equals_the_stored_json(self):
        fresh = plain(grid.enumerate_grid(grid.REDUCED, AUDITED))
        self.assertEqual(fresh, stored('grid.json')['reduced'])
        c = fresh['counts']
        self.assertEqual(c['inputs'], 184320)
        self.assertEqual(c['single_A_same'], c['single'])
        self.assertEqual(c['condition_predicts_pair_A'], c['inputs'])
        self.assertEqual(sorted(fresh['single_inputs_by_mechanism']), ['q1', 'q2', 'q3', 'q4', 'q5'])


class StoredLongRuns(unittest.TestCase):
    """The long variants are not repeated here; their stored numbers must be consistent with each other."""

    def test_full_grid(self):
        full = stored('grid.json')['full']
        c = full['counts']
        self.assertEqual((c['service_records'], c['inputs'], c['admissible']), (138600, 3326400, 3326400))
        self.assertEqual((c['single'], c['single_A_same'], c['single_A_different']), (1392, 1392, 0))
        self.assertEqual((c['single_B_same'], c['single_B_different']), (1392, 0))
        self.assertEqual((c['channel_iff_q4'], c['stored_iff_q5']), (1392, 1392))
        self.assertEqual(c['abstained'], c['inputs'] - c['single'])
        self.assertEqual(c['abstained_A_same'] + c['abstained_A_different'] + c['abstained_A_direct_rule_raised'],
                         c['abstained'])
        self.assertEqual(c['abstained_B_same'] + c['abstained_B_different'], c['abstained'])
        self.assertEqual(c['condition_predicts_pair_A'], c['inputs'])
        self.assertEqual(sum(full['abstained_A_different_by_state'].values()), c['abstained_A_different'])
        self.assertTrue(all(k.startswith('different:') for k in full['abstained_A_different_by_state']))
        self.assertEqual(sum(full['single_inputs_by_mechanism'].values()), c['single'])
        self.assertEqual((full['accepted_classes_count'], full['single_service_records']), (18, 58))

    def test_full_search(self):
        full = stored('fuzz.json')['full']
        c = full['counts']
        self.assertEqual((full['inputs'], full['prng_start']), (600000, 20261222))
        self.assertEqual(c['admissible'] + c['rejected_by_input_check'], c['inputs'])
        self.assertEqual(c['one_mechanism'] + c['abstained'], c['admissible'])
        self.assertEqual((c['one_mechanism_A_same'], c['one_mechanism_A_different']), (c['one_mechanism'], 0))
        self.assertEqual((c['one_mechanism_B_same'], c['one_mechanism_B_different']), (c['one_mechanism'], 0))
        self.assertEqual(c['abstained_A_same'] + c['abstained_A_different'] + c['abstained_A_direct_rule_raised']
                         + c.get('abstained_A_rule_with_phase_raised', 0), c['abstained'])
        self.assertEqual(sum(full['direct_rule_raised_by_type'].values()), c['abstained_A_direct_rule_raised'])
        self.assertEqual(c['rejected_both_keep'], c['rejected_by_input_check'])
        self.assertEqual(c['condition_predicts_pair_A'], c['inputs'])
        self.assertEqual(full['counterexamples'], [])
        # the reduced search is the beginning of the same pseudo-random sequence
        reduced = stored('fuzz.json')['reduced']
        self.assertEqual(reduced['prng_start'], full['prng_start'])
        self.assertLess(reduced['counts']['one_mechanism'], c['one_mechanism'])


if __name__ == '__main__':
    unittest.main()
