"""Small constructed receiver packets only. No timing run or raw data required."""
from copy import deepcopy
import unittest

from delivery131_check import evaluate, table


def example():
    call, control = '0' * 24, 'a' * 24
    pair = dict(owner=0, handler=2, n=256, planned_route=[0, 1], rep=0, runs=[])
    observed = dict(ref=call, expected=0, prepared=1, ready=2, replies=[])
    for measured, ref, offset in ((True, call, 0), (False, control, 100)):
        run = dict(ref=ref, measured=measured, start=10+offset,
                   sent_first=14+offset, sent_all=30+offset, receipts=[])
        for i in range(2):
            first, last, n, digest = table(2, bool(i))
            arrival = (16 if not i else 35) + offset
            run['receipts'].append(dict(ref=ref, received=arrival, committed=arrival+8,
                                        first=first, last=last, count=n, digest=digest, receiver=i))
            if measured:
                observed['replies'].append(dict(
                    ref=call, channel=i, sample=last,
                    effects=['first_key'] if i else ['present', 'first_key'],
                    match=not i, arrival=arrival, seen=arrival+2,
                    issued=arrival+3, delivered=arrival+4))
        pair['runs'].append(run)
    return observed, pair


class Tests(unittest.TestCase):
    def test_interpretation(self):
        actual = evaluate(*example(), set())[2]
        self.assertEqual(actual['wrong_carry'], 1)
        self.assertEqual(actual['before_paired'], 1)
        self.assertEqual(actual['first_unique'], 0)
        self.assertEqual(actual['both_unique'], 1)
        self.assertEqual(actual['both_excluded'], 0)

    def test_destination_effect_and_scope(self):
        observed, pair = example()
        for key, value in (('ref', 'f'*24), ('channel', 0), ('match', True),
                           ('sample', ['K0255', 'integer', 1]), ('effects', ['present'])):
            wrong = deepcopy(observed)
            wrong['replies'][1][key] = value
            with self.assertRaises(ValueError):
                evaluate(wrong, pair, set())
        for key, value in (('digest', 'x'), ('receiver', 0), ('count', 1)):
            wrong = deepcopy(pair)
            wrong['runs'][1]['receipts'][1][key] = value
            with self.assertRaises(ValueError):
                evaluate(observed, wrong, set())

    def test_strict_paired_time_and_direct_time(self):
        observed, pair = example()
        pair['runs'][1]['receipts'][1]['received'] = 120
        metrics = evaluate(observed, pair, set())[2]
        self.assertEqual((metrics['before_paired'], metrics['before_last']), (0, 1))
        observed['replies'][0]['delivered'] = 35
        metrics = evaluate(observed, pair, set())[2]
        self.assertEqual(metrics['before_last'], 0)

    def test_reordered_receiver_observations(self):
        obs, pair = example()
        obs['replies'].reverse()
        obs['replies'][1].update(seen=45, issued=48, delivered=49)
        result = evaluate(obs, pair, set())[2]
        self.assertEqual(result['tail_observed_first'], 1)
        self.assertEqual(result['tail_arrived_first'], 0)
        self.assertEqual(result['before_paired'], 0)

    def test_single_row_deadline(self):
        obs, pair = example()
        obs['replies'].pop()
        pair.update(n=1, planned_route=[0])
        for run in pair['runs']:
            run['receipts'].pop()
        result = evaluate(obs, pair, set())[2]
        self.assertEqual(result['before_last'], 0)
        self.assertEqual(result['before_commit'], 1)


if __name__ == '__main__':
    unittest.main()
