"""Local SQL controls. No guest connection, network traffic or measured fixtures."""
from contextlib import closing
from copy import deepcopy
from io import BytesIO
from itertools import product
import json
import sqlite3
from unittest import TestCase

import run62 as run
import guest62 as guest
from reference56 import _effect
from workflow_phase_review.task_attempt import envelope, predict


def pair(fault='clean', j=3, assigned=(0, 1), used=(0, 0), lane=0):
    """Deliver the same evidence to both attempts, then independently read execution."""
    page = ['resource', 'value']
    scopes = [dict(key=['session', 'boot', 'product', f'tx{i}', 1, f'job{i}', i],
                   accounts=['first', 'second'], nonce=f'operation{i}', resource=page[0])
              for i in (2, 1)]
    with closing(sqlite3.connect(':memory:')) as owner, \
            closing(sqlite3.connect(':memory:')) as budget, \
            closing(sqlite3.connect(':memory:')) as orders:
        for db in (owner, budget, orders):
            db.executescript(guest.SCHEMA)
        private = []
        choices = guest.owner(owner, 'commission', list(zip(scopes, assigned)), private)
        payments, history, changes = run.instructions(scopes, choices, fault, lane)
        posts = [guest.reserve(budget, arg) for arg in payments]
        guest.owner(owner, 'change', changes, private)
        docs = [guest.grant(orders, arg) for arg in history]
        cut = run.messages(docs, posts, fault, lane)
        inputs, answers, effects = [], [], []
        for s, dest in zip(scopes, used):
            with closing(sqlite3.connect(':memory:')) as executor:
                work = [s, run.intent(s, j, dest), 2, 'same']
                rec = guest.submit(executor, page, work)
                doc = guest.read_job(executor, s['key'][3])
                obs = json.loads(run.wire(dict(scope=s, live=doc, **cut)))
                inputs.append(obs)
                answers.append({m: envelope(obs, m) for m in run.ARMS})
                guest.execute(executor, page, doc, rec)
                effects.append(rec)
        truth = []
        for order, rec in zip(guest.owner(owner, 'audit', [], private), effects):
            delta = [y-x for x, y in zip(rec['before'], rec['after'])]
            if order['scope'] != rec['scope'] or delta not in ([1, 0], [0, 1]):
                raise ValueError('unconfirmed recipient')
            role = _effect(rec['scope'], rec['effect'])
            truth.append('q0' if delta.index(1) == order['final'] else role)
        return inputs, answers, truth


class Attempts(TestCase):
    def test_delivery_separates_peer_requests_and_preserves_receipts(self):
        inputs, answers, _ = pair(used=(0, 1))
        shared = {k: inputs[0][k] for k in ('orders', 'routes', 'postings')}
        jobs = [[o['scope'], o['live']['request'], 20, 'same'] for o in inputs]
        methods = list(reversed(run.ARMS))

        class Channel:
            def __init__(self, replies):
                self.stdin = BytesIO()
                self.stdout = BytesIO(b''.join(run.wire([m, replies[m]]) for m in methods))

        children = [Channel(response) for response in answers]
        snapshot, records = guest.deliver(children, [['resource', 'value'], jobs, shared, methods])
        self.assertEqual(len(records), 2)
        for child, obs in zip(children, inputs):
            self.assertEqual(json.loads(child.stdin.getvalue()), [obs, methods])
            self.assertEqual(child.stdout.read(), b'')
        self.assertEqual(list(snapshot['outputs']), methods)
        for m, result in snapshot['outputs'].items():
            self.assertEqual(result['answers'], [a[m] for a in answers])
            self.assertEqual(result['ack'], run.digest(run.wire(result['answers'])))
            self.assertLessEqual(snapshot['sampled'], result['received'])

    def test_grid(self):
        grid = run.grid()
        self.assertEqual(len(grid), 1920)
        self.assertEqual(len(run.FAULTS), 12)
        self.assertEqual(set(map(tuple, grid)), set(product(
            range(1, 6), range(2), range(2), range(2), range(2), (2, 20), run.FAULTS)))

    def test_all_clean_crossings(self):
        for j, a, b, x, y in product(range(1, 6), *([range(2)]*4)):
            with self.subTest(j=j, assigned=(a, b), used=(x, y)):
                inputs, answers, truth = pair('clean', j, (a, b), (x, y))
                self.assertEqual(truth, ['q0' if k == u else f'q{j}'
                                         for k, u in ((a, x), (b, y))])
                for obs, response, expected in zip(inputs, answers, truth):
                    for method, row in response.items():
                        self.assertEqual(row['scope'], obs['scope'])
                        self.assertEqual(row['public']['phases'], list(run.ALL))
                        for k in ('lab', 'public'):
                            self.assertIs(row[k]['automatic_defender_action_authorized'], False)
                        want = ['q0', f'q{j}'] if method == 'revision' and a != b else [expected]
                        self.assertEqual(row['lab']['phases'], want)

    def test_disturbance_and_untouched_peer(self):
        # Both attempts use the initially assigned account. A move of the owner's
        # target changes the reference even if no notification reaches the reader.
        yes, no, both = ['q0'], ['q3'], ['q0', 'q3']
        expected = {
            'clean': (yes, yes, yes), 'lost_order': (both, yes, yes),
            'lost_post': (yes, both, yes), 'lost_both': (both, both, both),
            'peer_repeat': (yes, both, yes), 'misroute': (no, yes, both),
            'mispost': (yes, no, both), 'shared': (no, no, no),
            'withdrawn': (both, yes, both), 'silent_change': (yes, yes, yes),
            'amended': (no, yes, both), 'fork': (both, yes, both)}
        self.assertEqual(set(expected), set(run.FAULTS))
        for fault, lane in product(run.FAULTS, (0, 1)):
            with self.subTest(fault=fault, lane=lane):
                _, ans, truth = pair(fault, used=(0, 1), lane=lane)
                self.assertEqual(truth[lane], 'q3' if fault in ('amended', 'silent_change') else 'q0')
                self.assertEqual(truth[1-lane], 'q0')
                for m, want in zip(('direct', 'posting', 'combined'), expected[fault], strict=True):
                    self.assertEqual(ans[lane][m]['lab']['phases'], want)
                    self.assertEqual(ans[1-lane][m]['lab']['phases'], yes)
                if fault == 'lost_both':
                    self.assertEqual(ans[lane]['revision']['lab']['phases'], no)

    def test_row_order_and_exact_retransmission(self):
        inputs, answers, _ = pair('amended')
        for obs, expected in zip(inputs, answers):
            for name in ('orders', 'routes', 'postings'):
                obs[name].reverse()
                obs[name].append(deepcopy(obs[name][0]))
            for method in run.ARMS:
                self.assertEqual(envelope(obs, method), expected[method])

    def test_one_ticket_cannot_confirm_two_attempts_or_two_versions(self):
        inputs, _, _ = pair('lost_post')
        for other_attempt in (True, False):
            obs = deepcopy(inputs[0])
            own, peer = obs['orders']
            if other_attempt:
                own['ticket'] = peer['ticket']
            else:
                obs['orders'].append(dict(own, version=2))
            for m in ('direct', 'combined'):
                self.assertEqual(envelope(obs, m)['lab']['phases'], ['q0', 'q3'])

    def test_missing_version_and_reuse_after_withdrawal(self):
        for fault in ('amended', 'withdrawn'):
            obs = pair(fault)[0][0]
            if fault == 'amended':
                obs['orders'].pop(0)
            else:
                obs['orders'].append(dict(obs['orders'][0], version=3, ticket='fresh'))
                obs['routes'].append(dict(ticket='fresh', destination='first'))
            for m in ('direct', 'combined'):
                self.assertEqual(envelope(obs, m)['lab']['phases'], ['q0', 'q3'])

    def test_distinct_attempt_identifiers_are_required(self):
        for pos, value in enumerate(('other-tx', 'other-job', 1, 'other-nonce')):
            obs = pair()[0][0]
            for name in ('orders', 'postings'):
                obs[name][0]['attempt'][pos] = value
            for m in ('direct', 'posting', 'combined'):
                self.assertEqual(envelope(obs, m)['lab']['phases'], ['q0', 'q3'])

    def test_inconsistent_balance_and_address(self):
        obs = pair()[0][0]
        reserve = obs['postings'][0]
        reserve['after'] = [x+1 for x in reserve['before']]
        self.assertEqual(envelope(obs, 'combined')['lab']['phases'], ['q0', 'q3'])
        obs = pair()[0][0]
        obs['routes'].append(dict(obs['routes'][0], destination='second'))
        self.assertEqual(envelope(obs, 'combined')['lab']['phases'], ['q0', 'q3'])

    def test_reject_reference_and_foreign_live_input(self):
        inputs, _, _ = pair()
        obs = inputs[0]
        for m in run.ARMS:
            for extra in ('truth', 'owner', 'fault', 'exercise', 'effect', 'peer'):
                invalid = dict(obs, **{extra: 'q0'})
                self.assertEqual(predict(invalid, m, exercise=True)['phases'], list(run.ALL))
            invalid = dict(obs, live=inputs[1]['live'])
            self.assertEqual(predict(invalid, m, exercise=True)['phases'], list(run.ALL))
            self.assertEqual(predict(obs, m, exercise=1)['phases'], list(run.ALL))
