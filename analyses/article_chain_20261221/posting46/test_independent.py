"""Reconstruct three answers to three different questions from the primary records."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
import json
from pathlib import Path
import sqlite3
import unittest


ROOT = Path(__file__).resolve().parent
OLD = ('clean', 'order', 'use', 'absent', 'foreign', 'bad_witness', 'shared', 'split')
FAULTS = ('clean', 'tie', 'no_need', 'no_reserve', 'swap_need', 'swap_reserve')
METHODS = ('copies', 'object', 'need_only', 'reserve_only', 'recipient', 'agree', 'select')
DEADLINE = 250_000_000


def table(folder, name, query):
    uri = (folder / (name + '.sqlite')).as_uri() + '?mode=ro&immutable=1'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return db.execute(query).fetchall()


def verdict(answer, truth):
    if truth not in answer:
        return '-'
    return '+' if len(answer) == 1 else '?'


def timely(answer, truth, elapsed):
    return verdict(answer, truth) == '+' and 0 <= elapsed < DEADLINE


class PrimaryAudit(unittest.TestCase):
    def test_strict_deadline(self):
        self.assertTrue(timely(['q0'], 'q0', DEADLINE-1))
        self.assertFalse(timely(['q0'], 'q0', DEADLINE))
        self.assertFalse(timely(['q0', 'q3'], 'q0', 1))
        self.assertFalse(timely(['q3'], 'q0', 1))

    def test_primary_records(self):
        for node in ('internal', 'mtd'):
            with self.subTest(node=node):
                self.check_node(ROOT / node)

    def check_node(self, folder):
        grid = json.loads((folder/'grid.json').read_bytes())
        self.assertCountEqual([tuple(row[:5]) for row in grid],
                              product(range(1, 6), OLD, range(2), range(2), FAULTS))
        rows = list(map(json.loads, (folder/'issued.jsonl').read_bytes().splitlines()))
        self.assertEqual(len(rows), 1920)
        txs = {row['input']['obs']['key'][3] for row in rows}
        self.assertEqual(len(txs), len(rows))

        def by_tx(db, relation, fields, multiple=False):
            records = table(folder, db, 'SELECT tx, ' + fields + ' FROM ' + relation)
            self.assertEqual(len(records), len(txs)*(2 if multiple else 1))
            found = defaultdict(dict)
            for tx, *values in records:
                token = values.pop(0) if multiple else tx
                self.assertNotIn(token, found[tx])
                found[tx][token] = values
            self.assertEqual(set(found), txs)
            if multiple:
                self.assertEqual({len(values) for values in found.values()}, {2})
                return found
            return {tx: record[tx] for tx, record in found.items()}

        orders = by_tx('owner', 'orders', 'cell, stamp')
        needs = by_tx('receiver', 'needs', 'ref, units, stamp')
        opening = by_tx('receiver', 'opening', 'cell, ref, units', True)
        reserve = by_tx('receiver', 'reserve', 'cell, product, units, stamp')
        balances = by_tx('receiver', 'balances', 'cell, remaining, product', True)
        counts = defaultdict(Counter)
        changes = defaultdict(Counter)
        previous = -1
        for i, row in enumerate(rows):
            pair, side = divmod(i, 2)
            obs = row['input']['obs']
            tx = obs['key'][3]
            destination, approved = orders[tx]
            ref, units, opened = needs[tx]
            initial, raw, amount, reserved = reserve[tx]
            self.assertGreater(units, 0)
            self.assertEqual(amount, units)
            self.assertEqual({value[1] for value in opening[tx].values()}, {units})
            self.assertEqual(opening[tx].keys(), balances[tx].keys())
            self.assertIn(destination, opening[tx])
            self.assertIn(initial, opening[tx])
            wanted, = [cell for cell, (basis, _) in opening[tx].items() if basis == ref]
            final, = [cell for cell, (left, _) in balances[tx].items() if left == 0]
            for cell, value in balances[tx].items():
                self.assertEqual(value, [0, raw] if cell == final else [units, None])
            value = json.loads(raw)
            self.assertEqual(value, obs['work']['product'])
            if len(value) == 1:
                operation = 2 if value[0] is True else 1
            else:
                operation = {'match': 3, 'peer': 4, 'copy': 5}[value[0]]
            target = 'q' + str(operation)
            truths = ('q0' if destination == initial else target,
                      'q0' if wanted == initial else target,
                      'q0' if wanted == final else target)
            planned, old, apart, flip, fault, first = grid[pair]
            self.assertEqual((operation, destination != wanted, initial != final, initial != destination),
                             (planned, apart, flip, first ^ side))
            signature = (operation, obs['work']['page'], units)
            if side:
                self.assertEqual(signature, peer)
            else:
                peer = signature
            result = row['result']
            times = [previous, row['begin'], opened, approved, reserved, result['tick'], row['received']]
            self.assertEqual(times, sorted(times))
            previous = row['received']
            elapsed = row['received'] - row['begin']
            answers = result['answers']
            self.assertEqual(set(answers), set(METHODS))
            if old == 'shared':
                self.assertEqual(verdict(answers['object'], truths[0]), '-')
                self.assertEqual(verdict(answers['copies'], truths[0]), '-')
            # Clean and swapped receiver records have opposite implications
            # for the same reservation. A post-receipt move swaps them back.
            if fault == 'clean' or fault.startswith('swap_'):
                self.assertEqual(verdict(answers['recipient'], truths[1]),
                                 '+' if fault == 'clean' else '-')
                self.assertEqual(verdict(answers['recipient'], truths[2]),
                                 '+' if (fault == 'clean') != bool(flip) else '-')
            else:
                self.assertEqual(answers['recipient'], ['q0', target])
            votes = [answers[k] for k in ('copies', 'object', 'recipient')]
            self.assertEqual(answers['agree'], votes[0] if votes[0] == votes[1] == votes[2]
                             else ['q0', target])
            for name, answer in answers.items():
                self.assertIn(answer, (['q0'], [target], ['q0', target]))
                for role, truth in zip(('supplier', 'need', 'final'), truths):
                    status = verdict(answer, truth)
                    bucket = counts[role, name, truth]
                    bucket[status] += 1
                    bucket['timely'] += timely(answer, truth, elapsed)
                    bucket['late'] += elapsed >= DEADLINE
                    changes[role, name, truth][verdict(answers['copies'], truth) + status] += 1

        # Account for every call separately under all three definitions.
        # Each operation contributes 192 matches and 192 mismatches per node.
        for role, name in product(('supplier', 'need', 'final'), METHODS):
            for j in range(6):
                bucket = counts[role, name, 'q'+str(j)]
                self.assertEqual(sum(bucket[k] for k in '+-?'), 960 if j == 0 else 192)
                self.assertLessEqual(bucket['timely'], bucket['+'])
                self.assertLessEqual(bucket['+'] - bucket['timely'], bucket['late'])
                self.assertEqual(sum(changes[role, name, 'q'+str(j)].values()),
                                 960 if j == 0 else 192)

        # Rows = copies, columns = the alternative, both ordered +, -, ?.
        # These are paired classifications before applying the time limit.
        # Predicted from the balanced grid before reading either archive.
        # Recipient +/-/? = 480/480/960, 320/640/960, 480/480/960.
        # Select +/-/? = 960/240/720, 520/680/720, 600/600/720.
        # Matrices per nonzero phase are identical by design. Selection is
        # asymmetric in q0 and qj, so also check q0 separately by subtraction.
        expected = {
            'supplier': {'recipient': ((240,240,480, 180,180,360, 60,60,120),
                                       (24,24,48, 18,18,36, 6,6,12)),
                         'select': ((570,90,300, 150,150,420, 240,0,0),
                                    (60,12,24, 12,12,48, 24,0,0))},
            'need': {'recipient': ((140,280,420, 140,280,420, 40,80,120),
                                   (14,28,42, 14,28,42, 4,8,12)),
                     'select': ((320,160,360, 80,400,360, 120,120,0),
                                (34,20,30, 6,36,42, 12,12,0))},
            'final': {'recipient': ((210,210,420, 210,210,420, 60,60,120),
                                    (21,21,42, 21,21,42, 6,6,12)),
                      'select': ((360,120,360, 120,360,360, 120,120,0),
                                 (39,15,30, 9,33,42, 12,12,0))},
        }
        for role, methods in expected.items():
            for name, (total, each) in methods.items():
                zero = tuple(n-5*k for n,k in zip(total, each))
                for j in range(6):
                    observed = changes[role, name, 'q'+str(j)]
                    self.assertEqual(tuple(observed[a+b] for a,b in product('+-?', repeat=2)),
                                     each if j else zero, (role, name, j))
        return counts, changes


if __name__ == '__main__':
    unittest.main()
