"""Offline observation controls, with no ledger of outcomes or network client."""
from copy import deepcopy
from itertools import permutations, product
from pathlib import Path
import sys
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'experiments' /
                       'article2-attack-state-lab-v02'))
from workflow_phase_review.task_continuation import ARMS, predict


KEY = [f'id{i}' for i in range(7)]
ALL = {f'q{i}' for i in range(6)}
OTHER = ALL - {'q0'}


def event(source, value, version=1, received=99):
    return dict(attempt=KEY.copy(), source=source, version=version,
                value=value, received=received)


def publish(account, version, received=99):
    a, b = [v for v in 'abc' if v != account]
    return [event('route', [account, a], version, received),
            event('budget', [b, account], version, received),
            event('notice', None, version, received)]


def sample(chain='a', dest='a', prev=3):
    events = []
    if prev is not None:
        events.append(event('previous', [int(i == prev) for i in range(1, 6)], received=50))
    for v, account in enumerate(chain, 1):
        events.extend(publish(account, v, 70 + v))
    return dict(attempt=KEY.copy(), accounts=list('abc'), cut=100,
                request=dict(read='page', destination=dest), events=events)


class Continuation(TestCase):
    def score(self, p, arm='versioned', exercise=True):
        before = deepcopy(p)
        out = predict(p, arm, exercise=exercise)
        self.assertEqual(p, before)
        self.assertIs(out['automatic_defender_action_authorized'], False)
        self.assertIsInstance(out['reason'], str)
        self.assertTrue(out['reason'].strip())
        phases = out['phases']
        self.assertIsInstance(phases, list)
        self.assertTrue(set(phases) <= ALL and phases)
        self.assertEqual(len(phases), len(set(phases)))
        return set(phases)

    def test_public_diagnostic_only(self):
        self.assertEqual(tuple(ARMS), ('request', 'route', 'registry', 'history',
                                      'last', 'versioned', 'strict'))
        for arm, switch in product(ARMS, (False, None, 1, 'true')):
            self.assertEqual(self.score(sample(), arm, switch), ALL)
        for arm in ARMS:
            answer = predict(sample(), arm)
            self.assertEqual(set(answer['phases']), ALL)
            self.assertIs(answer['automatic_defender_action_authorized'], False)

    def test_clean_pairs_renewal_change_and_return(self):
        for chain, dest, prev in product(('a', 'aa', 'ab', 'abc', 'aba'), 'abc', range(1, 6)):
            with self.subTest(chain=chain, destination=dest, previous=prev):
                p = sample(chain, dest, prev)
                same = dest == chain[-1]
                self.assertEqual(self.score(p, 'request'), ALL)
                self.assertEqual(self.score(p, 'history'), {'q0', f'q{prev}'})
                for arm in ('last', 'versioned'):
                    self.assertEqual(self.score(p, arm), {'q0'} if same else {f'q{prev}'})
                for arm in ('registry', 'strict'):
                    self.assertEqual(self.score(p, arm), {'q0'} if same else OTHER)

    def test_one_publication_does_not_identify_its_intended_recipient(self):
        for account, dest in product('abc', repeat=2):
            p = sample(account, dest)
            allowed = next(r['value'] for r in p['events'] if r['source'] == 'route')
            self.assertEqual(self.score(p, 'route'), ALL if dest in allowed else OTHER)
            next(r for r in p['events'] if r['source'] == 'budget')['value'] = allowed[::-1]
            self.assertEqual(self.score(p), {'q0', 'q3'} if dest in allowed else {'q3'})
            self.assertEqual(self.score(p, 'strict'), ALL if dest in allowed else OTHER)

    def test_enumerate_possible_owners_and_handlers_independently(self):
        # Compare the set-valued result with all hidden owner/handler assignments
        # consistent with two authoritative lists and the chosen persistence model.
        for route, budget, dest, prev in product(('ab', 'bc', 'ac'), ('ab', 'bc', 'ac'),
                                                 'abc', (None, 1, 2, 3, 4, 5)):
            p = sample('', dest, prev)
            p['events'].extend([event('route', list(route)), event('budget', list(budget)),
                                event('notice', None)])
            for arm in ARMS:
                compatible = set()
                for owner, handler in product('abc', range(1, 6)):
                    if arm not in ('request', 'history') and owner not in route:
                        continue
                    if arm not in ('request', 'history', 'route') and owner not in budget:
                        continue
                    if prev and arm in ('last', 'versioned', 'history') and handler != prev:
                        continue
                    compatible.add('q0' if owner == dest else f'q{handler}')
                self.assertEqual(self.score(p, arm), compatible, (route, budget, dest, prev, arm))

    def test_identical_request_can_change_handlers_without_notice(self):
        for prev in range(1, 6):
            p = sample('b', 'a', prev)
            prediction = self.score(p)
            # Only the held-out outcome changes. These are logic controls,
            # not measured application results.
            possible_outcomes = [f'q{i}' for i in range(1, 6)]
            self.assertEqual(sum(prediction == {q} for q in possible_outcomes), 1)
            self.assertEqual(sum(q not in prediction for q in possible_outcomes), 4)
            strict = self.score(p, 'strict')
            self.assertEqual(sum(q not in strict for q in possible_outcomes), 0)
            self.assertGreater(len(strict), 1)

    def test_invalid_times_versions_shapes_and_hidden_fields(self):
        for key, value in (('received', False), ('received', -1), ('version', True),
                           ('version', 0), ('value', [1, 0, 0, 0, 1]),
                           ('value', [False, 1, 0, 0, 0]), ('truth', 'q0')):
            p = sample()
            p['events'][0][key] = value
            self.assertEqual(self.score(p), ALL)
        p = sample()
        for value in (['a', 'a'], ['a'], ['a', 'foreign']):
            p['events'][1]['value'] = value
            self.assertEqual(self.score(p), ALL)

    def test_order_and_exact_duplicates(self):
        p = sample('aba', 'c')
        # A retry of the oldest event arrives last. Its receive order cannot
        # displace the newer observed version.
        p['events'].extend(publish('a', 1, 99))
        p['events'].extend(publish('b', 2, 98))
        for arm in ARMS:
            reversed_rows = dict(p, events=list(reversed(p['events'])))
            self.assertEqual(self.score(p, arm), self.score(reversed_rows, arm))
        self.assertEqual(self.score(p), {'q3'})
        self.assertEqual(self.score(dict(p, request=dict(read='page', destination='a'))), {'q0'})

    def test_account_order_and_opaque_key_do_not_predict_purpose(self):
        for order, dest in product(permutations('abc'), 'abc'):
            p = sample('abc', dest)
            p['accounts'] = list(order)
            p['attempt'].reverse()
            for row in p['events']:
                row['attempt'] = p['attempt'].copy()
                if row['source'] in ('route', 'budget'):
                    row['value'].reverse()
            self.assertEqual(self.score(p), {'q0'} if dest == 'c' else {'q3'})

    def test_strict_cut_and_completely_unobserved_change(self):
        p = sample()
        for at in (100, 101):
            updated = dict(p, events=p['events']+publish('b', 2, at))
            for arm in ARMS:
                self.assertEqual(self.score(updated, arm), self.score(p, arm))
        p['events'].extend(publish('b', 2, 99))
        self.assertEqual(self.score(p), {'q3'})

    def test_notice_or_one_source_cannot_complete_an_amendment(self):
        for source in ('route', 'budget', 'notice'):
            p = sample()
            new = publish('b', 2)
            for row in new:
                if row['source'] != source:
                    row['received'] = p['cut']
            p['events'].extend(new)
            self.assertEqual(self.score(p), {'q0', 'q3'})
            self.assertEqual(self.score(p, 'strict'), ALL)
            if source == 'notice':
                self.assertEqual(self.score(p, 'last'), {'q0'})

    def test_internal_gap_despite_latest_complete_version(self):
        for source in ('route', 'budget', 'notice'):
            p = sample('abc')
            p['events'] = [r for r in p['events']
                           if (r['version'], r['source']) != (2, source)]
            self.assertEqual(self.score(p), {'q0', 'q3'})
            self.assertEqual(self.score(p, 'strict'), ALL)

    def test_no_foreign_attempt_can_fill_missing_documents(self):
        for i in range(len(KEY)):
            p = sample()
            for row in p['events']:
                if row['source'] != 'previous':
                    row['attempt'][i] = 'peer'
            self.assertEqual(self.score(p), {'q0', 'q3'})
            self.assertEqual(self.score(p, 'strict'), ALL)
            p['events'][0]['attempt'][i] = 'peer'
            for arm in ARMS:
                self.assertEqual(self.score(p, arm), ALL)

    def test_contradictory_publication_is_not_tie_broken_by_arrival_order(self):
        for source in ('route', 'budget'):
            p = sample()
            p['events'].append(event(source, ['b', 'c']))
            for _ in range(2):
                self.assertGreater(len(self.score(p)), 1)
                self.assertGreater(len(self.score(p, 'strict')), 1)
                p['events'].reverse()

    def test_missing_late_and_conflicting_previous_effect(self):
        for history in ([], [event('previous', [1, 0, 0, 0, 0], received=100)],
                        [event('previous', [1, 0, 0, 0, 0]),
                         event('previous', [0, 0, 0, 0, 1])]):
            p = sample('a', 'c', None)
            p['events'].extend(history)
            self.assertEqual(self.score(p, 'history'), ALL)
            self.assertGreater(len(self.score(p)), 1)
            self.assertEqual(self.score(p, 'strict'), OTHER)

    def test_no_reference_channel(self):
        p = sample()
        for arm in ARMS:
            for field in ('truth', 'handler', 'outcome', 'exercise', 'peer'):
                other = dict(p, **{field: 'q0'})
                self.assertEqual(self.score(other, arm), ALL)
            self.assertEqual(self.score(dict(p, request=dict(p['request'], handler='q3')), arm), ALL)
