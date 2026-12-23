"""Replay local records and perturb private copies only. No worker is started."""
from copy import deepcopy
from hashlib import sha256
import json
import unittest

if __package__:
    from . import launch50
else:
    import launch50
from workflow_phase_review import task_effect


ALL = ['q0', 'q1', 'q2', 'q3', 'q4', 'q5']


def events(node):
    with (launch50.HERE / node / 'events.jsonl').open(encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            yield row['obs'], row['reply']


class Effects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        examples = {}
        for obs, reply in events('internal'):
            doc, record, pointer = obs['assignment'], obs['reread'], obs['pointer']
            if obs['part'] != 1 or not record or not pointer:
                continue
            if not all(row['key'] == obs['key'] and row['effects'] == record['effects']
                       and row['receipt'] == doc['receipt'] for row in (pointer, record)):
                continue
            positive = [a for a, units in record['effects'] if units]
            if positive != [doc['allowed']]:
                continue
            work = obs['work']
            kind = work['product'][0] if work['field'] == 'content' else work['field']
            examples.setdefault(kind, (obs, reply['result']['tick']))
            if len(examples) == 5:
                break
        cls.examples = examples

    def setUp(self):
        self.obs, self.tick = deepcopy(self.examples['match'])

    def evaluate(self, obs=None, tick=None):
        result = task_effect.estimate(self.obs if obs is None else obs,
                                      self.tick if tick is None else tick, exercise=True)
        self.assertIs(result['automatic_defender_action_authorized'], False)
        return result['answers']['bound']

    def test_exact_replay_and_normal_mode_keeps_routine_explanation(self):
        for node in ('internal', 'mtd'):
            count = 0
            for obs, reply in events(node):
                tick = reply['result']['tick']
                self.assertEqual(task_effect.estimate(obs, tick, exercise=True), reply['result'])
                normal = task_effect.estimate(obs, tick)
                self.assertEqual(normal['answers']['bound'], reply['public'])
                self.assertIn('q0', reply['public'])
                self.assertGreater(len(reply['public']), 1)
                self.assertIs(normal['automatic_defender_action_authorized'], False)
                count += 1
            self.assertEqual(count, 6400, node)

    def test_same_operation_changed_application(self):
        for name, role in zip(('items', 'access', 'match', 'channel', 'copy'), ALL[1:]):
            obs, tick = deepcopy(self.examples[name])
            self.assertEqual(self.evaluate(obs, tick), ['q0'])
            # Move the exact amount, then credit both. Work and mandate remain the same.
            amount = sum(units for _, units in obs['reread']['effects'])
            for field in ('pointer', 'reread'):
                for entry in obs[field]['effects']:
                    entry[1] = amount - entry[1]
            self.assertEqual(self.evaluate(obs, tick), [role])
            for field in ('pointer', 'reread'):
                for entry in obs[field]['effects']:
                    entry[1] = amount
            self.assertEqual(self.evaluate(obs, tick), [role])

    def test_observed_assignment_error_can_change_the_answer(self):
        doc = self.obs['assignment']
        self.assertEqual(self.evaluate(), ['q0'])
        doc['allowed'], = set(doc['accounts']) - {doc['allowed']}
        self.assertEqual(self.evaluate(), ['q3'])
        self.assertEqual(task_effect.estimate(self.obs, self.tick)['answers']['bound'],
                         ['q0', 'q3'])

    def test_pointer_loss_conflict_and_unavailable_read(self):
        self.assertEqual(self.evaluate(dict(self.obs, pointer=None)), ['q0'])
        self.assertEqual(self.evaluate(dict(self.obs, reread=None)), ['q0', 'q3'])
        self.assertEqual(self.evaluate(dict(self.obs, pointer=None, reread=None)), ['q0', 'q3'])
        left, right = self.obs['pointer']['effects']
        left[1], right[1] = right[1], left[1]
        self.assertEqual(self.evaluate(), ['q0', 'q3'])

    def test_each_component_of_the_key_is_required(self):
        for pos, old in enumerate(self.obs['key']):
            changed = 'another' if type(old) is str else old + 1
            for name in ('assignment', 'reread'):
                obs = deepcopy(self.obs)
                obs[name]['key'][pos] = changed
                self.assertEqual(self.evaluate(obs), ['q0', 'q3'], (pos, name))
            obs = deepcopy(self.obs)
            obs['pointer']['key'][pos] = changed
            self.assertEqual(self.evaluate(obs), ['q0'], pos)

    def test_reread_binding_and_quantity(self):
        read = self.obs['reread']
        for name, value in (('part', 2), ('part', True), ('path', 'elsewhere'),
                            ('receipt', 'other'), ('payload', '0' * 64)):
            self.assertEqual(self.evaluate(dict(self.obs, reread=dict(read, **{name: value}))),
                             ['q0', 'q3'], name)
        encoded = json.dumps([self.obs['work']['product'], 1], separators=(',', ':')).encode()
        amount = 1 + int.from_bytes(sha256(encoded).digest()[:2], 'big') % 97
        active, idle = sorted(read['effects'], key=lambda row: -row[1])
        self.assertEqual(active[1], amount)
        for bad in (0, -1, True, float(amount), amount + 1):
            active[1] = bad
            self.assertEqual(self.evaluate(), ['q0', 'q3'], bad)
        active[1] = amount
        idle[0] = active[0]
        self.assertEqual(self.evaluate(), ['q0', 'q3'])

    def test_no_first_effect_does_not_confirm_a_role(self):
        for row in (self.obs['reread'], self.obs['pointer']):
            for entry in row['effects']:
                entry[1] = 0
        self.assertEqual(self.evaluate(), ['q0', 'q3'])

    def test_observations_must_be_available_before_the_decision(self):
        self.assertEqual(self.evaluate(tick=self.obs['arrived']), ALL)
        for when in (self.obs['seen'] - 1, self.obs['arrived'] + 1):
            self.obs['reread']['at'] = when
            self.assertEqual(self.evaluate(), ['q0', 'q3'])
        self.obs['reread']['at'] = self.obs['arrived']
        self.assertEqual(self.evaluate(), ['q0'])
        self.obs['assignment']['at'] = self.obs['seen'] + 1
        self.assertEqual(self.evaluate(), ['q0', 'q3'])

    def test_budget_counts_from_operation_start_even_for_second_part(self):
        for obs, _ in events('internal'):
            if obs['part'] == 2 and obs['arrived'] < obs['begin'] + 249_999_999:
                deadline = obs['begin'] + 250_000_000
                self.assertNotEqual(self.evaluate(obs, deadline - 1), ALL)
                self.assertEqual(self.evaluate(obs, deadline), ALL)
                return
        self.fail('missing second part')

    def test_inconsistent_product_and_unexpected_label(self):
        self.assertEqual(self.evaluate(dict(self.obs, role='q0')), ALL)
        self.obs['work']['product'][0] = 'copy'
        self.assertEqual(self.evaluate(), ALL)
        obs, tick = deepcopy(self.examples['channel'])
        obs['work']['product'][1] = obs['work']['channel'] = 'another'
        self.assertEqual(self.evaluate(obs, tick), ALL)


if __name__ == '__main__':
    unittest.main()
