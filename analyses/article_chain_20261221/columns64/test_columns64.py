"""Local SQLite controls for the prepared-column observer. No remote fixtures."""
from contextlib import closing
from copy import deepcopy
from itertools import product
from pathlib import Path
import sqlite3
import sys
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'experiments' /
                       'article2-attack-state-lab-v02'))
from workflow_phase_review.task_columns import METHODS, update
from workflow_phase_review.task_continuation import predict


ALL = {f'q{i}' for i in range(6)}
OTHER = ALL - {'q0'}
ATTEMPT = [f'identifier{i}' for i in range(7)]


def snapshot(dest='c', previous=3):
    docs = [('route', ['a', 'b']), ('budget', ['a', 'c']), ('notice', None),
            ('previous', [int(i == previous) for i in range(1, 6)])]
    return dict(attempt=ATTEMPT.copy(), accounts=list('abc'), cut=100,
                request=dict(read='page', destination=dest),
                events=[dict(attempt=ATTEMPT.copy(), received=90, source=k, version=1, value=v)
                        for k, v in docs])


def message(columns=('k', 'body', 'k', 'body')):
    return dict(attempt=ATTEMPT.copy(), at=110, columns=list(columns))


def local_trace(j, reuse, pages):
    """Compare equivalent expressions independently of the guest and its logs."""
    with closing(sqlite3.connect(':memory:', cached_statements=0)) as db:
        db.execute('CREATE TABLE inbox(k PRIMARY KEY, body)')
        db.execute('INSERT INTO inbox VALUES (?, ?)', ('alpha', 'payload'))
        db.execute('CREATE TABLE output(k, result)')
        db.commit()
        fields, first = [], []

        def authorize(action, table, column, database, trigger):
            if action == sqlite3.SQLITE_READ and table == 'inbox':
                fields.append(column)
            return sqlite3.SQLITE_OK

        def trace(sql):
            if not first and sql.lstrip().upper().startswith('INSERT '):
                first.append(fields.copy())

        db.set_authorizer(authorize)
        db.set_trace_callback(trace)
        with db:
            for _ in range(pages):
                key, value = db.execute('SELECT k,body FROM inbox').fetchone()
                if not reuse and j <= 3:
                    expr = {1: 'length(k)', 2: 'body IS NOT NULL', 3: 'k=?'}[j]
                    db.execute('INSERT INTO output SELECT k,' + expr + ' FROM inbox',
                               (key,) if j == 3 else ())
                else:
                    result = {1: len(key), 2: value is not None, 3: key == 'alpha',
                              4: 'from_a_to_b', 5: value}[j]
                    db.execute('INSERT INTO output VALUES(?, ?)', (key, result))
        db.set_trace_callback(None)
        db.set_authorizer(None)
        columns, = first
        return columns, list(db.execute('SELECT * FROM output ORDER BY rowid'))


class Columns(TestCase):
    def score(self, p, msg, method='fixed', receipt=120, exercise=True, updated=True):
        before = deepcopy((p, msg))
        actual = update(p, msg, receipt, method, exercise=exercise)
        self.assertEqual((p, msg), before)
        self.assertIs(actual['automatic_defender_action_authorized'], False)
        self.assertIs(actual['updated'], updated)
        if not updated:
            self.assertEqual(actual, dict(predict(p, 'strict', exercise=exercise), updated=False))
        labels = actual['phases']
        self.assertTrue(labels and set(labels) <= ALL)
        self.assertEqual(len(labels), len(set(labels)))
        return set(labels)

    def test_strict_fallback_never_carries_over_the_previous_effect(self):
        for method, prev in product(METHODS, range(1, 6)):
            self.assertEqual(self.score(snapshot(previous=prev), None, method,
                                        receipt=None, updated=False), OTHER)
            self.assertEqual(self.score(snapshot('a', prev), None, method,
                                        receipt=None, updated=False), {'q0'})
            self.assertEqual(self.score(snapshot(previous=prev), message(), method), {'q2'})

    def test_first_insert_and_equivalent_sql(self):
        baseline = {1: {'q1', 'q3'}, 2: {'q2'}, 3: {'q1', 'q3'},
                    4: {'q4', 'q5'}, 5: {'q4', 'q5'}}
        for j, pages in product(range(1, 6), (1, 32)):
            with self.subTest(j=j, pages=pages):
                original, result = local_trace(j, False, pages)
                reused, equivalent = local_trace(j, True, pages)
                self.assertEqual(result, equivalent)
                self.assertEqual(len(result), pages)
                self.assertEqual(reused, ['k', 'body'])
                for method in METHODS:
                    self.assertEqual(self.score(snapshot(), message(original), method), OTHER
                                     if j in (4, 5) and method == 'portable' else baseline[j])
                fixed = self.score(snapshot(), message(reused), 'fixed')
                safe = self.score(snapshot(), message(reused), 'portable')
                self.assertEqual(fixed, {'q4', 'q5'})
                self.assertEqual(safe, OTHER)
                self.assertEqual(f'q{j}' in fixed, j in (4, 5))
                self.assertIn(f'q{j}', safe)

    def test_missing_event_is_different_from_no_repeated_columns(self):
        p = snapshot()
        self.assertEqual(self.score(p, None, updated=False), OTHER)
        self.assertEqual(self.score(p, message([]), updated=False), OTHER)
        self.assertEqual(self.score(p, message(['k', 'body'])), {'q4', 'q5'})
        self.assertEqual(self.score(p, message(['k', 'body']), 'portable'), OTHER)

    def test_only_intersect_with_supported_destinations(self):
        for method in METHODS:
            self.assertEqual(self.score(snapshot('a'), message(), method), {'q0'})
            p = snapshot()
            p['events'] = []
            self.assertEqual(self.score(p, None, method, updated=False), ALL)
            self.assertEqual(self.score(p, message(), method), {'q0', 'q2'})
            p = snapshot()
            p['events'][0]['value'] = ['a', 'c']
            self.assertEqual(self.score(p, message(), method), {'q0', 'q2'})
            p = snapshot()
            p['events'][2]['version'] = 2
            self.assertEqual(self.score(p, message(), method), {'q0', 'q2'})

    def test_unrecognized_fields_or_shape(self):
        p = snapshot()
        bad = [None, {}, [], dict(message(), truth='q2'), dict(message(), handler='q2'),
               dict(message(), columns='k,body'), dict(message(), columns=[['k'], 'body']),
               message(['body', 'k']), message(['k', 'body', 'k']),
               message(['k', 'body', 'k', 'destination']), message(['k', 'body']*3)]
        for method, msg in product(METHODS, bad):
            self.assertEqual(self.score(p, msg, method, updated=False), OTHER)
        self.assertEqual(self.score(p, message(), 'unregistered', updated=False), OTHER)
        self.assertEqual(self.score(dict(p, truth='q2'), message(), updated=False), ALL)

    def test_attempt_binding_in_every_coordinate(self):
        for method, i in product(METHODS, range(7)):
            msg = message()
            msg['attempt'][i] = 'peer'
            self.assertEqual(self.score(snapshot(), msg, method, updated=False), OTHER)

    def test_only_strictly_ordered_receipts(self):
        for method in METHODS:
            for at, receipt in ((99, 120), (100, 120), (120, 120), (121, 120),
                                (True, 120), (110, True), (110., 120), (110, 120.), (110, None)):
                self.assertEqual(self.score(snapshot(), dict(message(), at=at), method,
                                            receipt=receipt, updated=False), OTHER)
            self.assertEqual(self.score(snapshot(), dict(message(), at=101), method,
                                        receipt=102), {'q2'})

    def test_no_public_narrowing_or_automatic_action(self):
        self.assertEqual(tuple(METHODS), ('fixed', 'portable'))
        for method, switch in product(METHODS, (False, None, 1, 'true')):
            self.assertEqual(self.score(snapshot(), message(), method, exercise=switch,
                                        updated=False), ALL)
            result = update(snapshot(), message(), 120, method)
            self.assertEqual(set(result['phases']), ALL)
            self.assertIs(result['automatic_defender_action_authorized'], False)
            self.assertIs(result['updated'], False)
