from copy import deepcopy
from unittest import TestCase

from . import eve_trial as trial
from ..task_delivery import confirm


class DeliveryTests(TestCase):
    def setUp(self):
        self.key = ('reader', 'session', 'one', 'pages', 'clock', 'task')
        self.operation = 'operation'
        self.sent = dict(session='session', task='task', operation=self.operation, part=2, resource='file',
                         nonce='challenge', sha256='d' * 64, sent_ns=100)
        self.ack = dict(channel='exercise', available_ns=200, record=dict(role='exercise', **self.sent))
        self.ack['record'].pop('sent_ns')
        self.batch = trial.context(self.key, self.operation, 'file', 'exercise', 5)

    def evaluate(self, ack, tick=300):
        return trial.decide(self.key, self.batch, 10, self.operation, 'file',
                            [(self.sent, ack)] * 2, tick)['methods']['latest']

    def test_strict_prefix_expiry_and_channel(self):
        self.assertEqual(self.evaluate(self.ack)['phase'], 'q5')
        self.assertIsNone(self.evaluate(self.ack, 200)['phase'])
        self.assertIsNone(self.evaluate(self.ack, 100 + 500 * trial.MS)['phase'])
        self.assertIsNone(self.evaluate(dict(self.ack, available_ns=99))['phase'])
        self.assertIsNone(self.evaluate(dict(self.ack, channel='service'))['phase'])
        self.assertIsNone(self.evaluate(None)['phase'])

    def test_scope_and_challenge(self):
        for name in ('session', 'operation', 'part', 'resource', 'nonce', 'task', 'sha256'):
            ack = deepcopy(self.ack)
            ack['record'][name] = 1 if name == 'part' else 'mismatch'
            self.assertEqual(self.evaluate(ack)['status'], 'unbound_receipt', name)

    def test_no_selection_on_conflict(self):
        proof = dict(self.ack, channel='service', record=dict(self.ack['record'], role='service'))
        result = self.evaluate(proof)
        self.assertEqual(result['status'], 'route_conflict')
        self.assertIsNone(result['phase'])
        self.assertFalse(result['automatic_defender_action_authorized'])

    def test_no_owner_no_phase(self):
        self.batch.pop()
        self.assertEqual(self.evaluate(self.ack)['status'], 'unverified_context')

    def test_bad_owner_key_and_missing_send(self):
        row = trial.decide(self.key, self.batch, 10, self.operation, 'file',
                           [(self.sent, self.ack)] * 2, 300)['state']
        for token, sent in [('other', self.sent), (self.operation, None), (self.operation, dict(self.sent, part=True))]:
            self.assertIsNone(confirm(row, key=self.key, token=token, resource='file',
                                      sent=sent, proof=self.ack, lifetime_ns=500)['phase'])

    def test_future_outcome_cannot_affect_inputs(self):
        rows = [dict(condition='future', transfers=[dict(source=self.ack['record'], sent_ns=100,
                    sink=self.ack['record'], channel='exercise', arrived_ns=200)] * 2)]
        before = trial.inputs(rows, 0)
        rows[0]['transfers'].append(dict(channel='service'))
        self.assertEqual(trial.inputs(rows, 0), before)

    def test_plan_balance(self):
        cases = list(trial.schedule())
        self.assertEqual(len(cases), 56)
        for condition in trial.CONDITIONS:
            for resource in trial.RESOURCES:
                self.assertEqual(sum(pair[:2] == (condition, resource) for pair in cases), 4)
