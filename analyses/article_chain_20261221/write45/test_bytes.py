"""Reconstruct exercise outcomes from both files and the original order journal."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parent
METHODS = ('before', 'local', 'veto', 'direct_before', 'direct_local')
FAULTS = ('clean', 'order', 'use', 'absent', 'foreign', 'bad_witness', 'shared', 'split')
DEADLINE = 250_000_000


def outcome(mark, expected, changed, elapsed):
    """Keep actual writes even when late. A replaced call cannot earn credit."""
    if not mark:
        return 'held'
    if changed:
        return 'stale'
    if mark != expected:
        return 'wrong'
    return 'correct' if elapsed < DEADLINE else 'late_correct'


def expected_mark(method, fault, correct, opposite):
    """Predictions implied by the experimental conditions, not by stored answers."""
    if method == 'veto':
        return {'clean': correct, 'shared': opposite}.get(fault, 0)
    if method in ('direct_before', 'direct_local'):
        if fault in ('absent', 'foreign'):
            return 0
        return opposite if fault in ('bad_witness', 'shared') else correct
    if fault == 'split':
        return 0
    return opposite if fault in ('order', 'use', 'shared') else correct


class FileAudit(unittest.TestCase):
    def test_deadline_and_wrong_call(self):
        self.assertEqual(outcome(1, 1, False, DEADLINE-1), 'correct')
        self.assertEqual(outcome(1, 1, False, DEADLINE), 'late_correct')
        self.assertEqual(outcome(2, 1, False, DEADLINE), 'wrong')
        self.assertEqual(outcome(1, 1, True, DEADLINE), 'stale')
        self.assertEqual(outcome(0, 1, True, DEADLINE), 'held')

    def test_readback(self):
        for node in ('internal', 'mtd'):
            with self.subTest(node=node):
                self.archive(ROOT / node)

    def archive(self, folder):
        files = [(folder / (name+'.bin')).read_bytes() for name in ('left', 'right')]
        self.assertEqual([len(x) for x in files], [800*512]*2)
        grid = (folder/'grid.json').read_bytes()
        self.assertEqual(json.loads((folder/'prepared.json').read_bytes()),
                         dict(mode='full', grid=sha256(grid).hexdigest()))
        plan = json.loads(grid)
        bits = range(2)
        self.assertEqual(Counter(map(tuple, plan)), Counter(product(range(1,6), bits, bits, FAULTS, range(5))))
        orders, issued, applied = [list(map(json.loads, (folder/(name+'.jsonl')).read_bytes().splitlines()))
                                   for name in ('owner', 'issued', 'applied')]
        self.assertEqual([len(x) for x in (orders, issued, applied)], [800]*3)
        counts = defaultdict(Counter)
        seen = set()
        serial, previous = 0, -1
        for i, (order, event, use) in enumerate(zip(orders, issued, applied)):
            blocks = [x[512*i:512*(i+1)] for x in files]
            self.assertEqual(blocks.count(bytes(512)), 1)
            actual = 1 - blocks.index(bytes(512))
            block = blocks[actual]
            raw = block[:384].rstrip(b'\0')
            self.assertTrue(raw.endswith(b'\n'))
            content = json.loads(raw.decode('utf-8'))
            key = order['key']
            serial += 1
            self.assertEqual((key[4], key[6]), (serial, serial))
            self.assertIn(order['target'], (0, 1))
            self.assertEqual(event['obs']['key'], key)
            self.assertEqual(content, dict(key=key, product=event['obs']['work']['product']))
            self.assertEqual(block[389:400] + block[480:], bytes(43))
            self.assertNotIn(key[3], seen)
            seen.add(key[3])
            successor = block[400:480].rstrip(b'\0').decode('ascii')
            changed = bool(successor)
            if changed:
                serial += 1
                self.assertNotIn(successor, seen)
                seen.add(successor)
                self.assertEqual(use['current'], key[:3]+[successor, key[4]+1, key[5], key[6]+1])
            else:
                self.assertEqual(use['current'], key)

            # Only the stored product, the occupied file and the owner's
            # original choice define the target. Compare with the plan last.
            value = content['product']
            if len(value) == 1:
                operation = 2 if value[0] is True else 1
            else:
                operation = {'match': 3, 'peer': 4, 'copy': 5}[value[0]]
            first, second = event['obs']['work']['page']
            self.assertEqual(value, {1:[first], 2:[True], 3:['match', first],
                                     4:['peer', key[3], 'store'], 5:['copy', second]}[operation])
            mismatch = actual != order['target']
            expected = 1 + (operation if mismatch else 0)
            opposite = 1 + (0 if mismatch else operation)
            self.assertEqual(plan[i][:3], [operation, int(mismatch), int(changed)])
            mode = plan[i][3]
            self.assertCountEqual([w['name'] for w in use['writes']], METHODS)
            self.assertEqual(len(set(event['tokens'])), 2)
            self.assertEqual(event['output']['object'], event['tokens'][actual])
            self.assertEqual(event['output']['key'], key)
            grant = event['grant']
            if mode == 'absent':
                self.assertIsNone(grant)
            else:
                self.assertEqual(grant['key'] != key, mode == 'foreign')
                self.assertLessEqual(event['signed'], grant['at'])
                self.assertLess(grant['at'], event['obs']['seen'])
                wrong = mode in ('bad_witness', 'shared')
                self.assertEqual(grant['object'], event['tokens'][order['target'] ^ wrong])
            start = event['begin']
            clocks = [previous, start, order['issued'], event['signed'], event['obs']['seen'],
                      event['output']['at'], event['result']['tick'], event['result']['issued'],
                      event['received'], use['settled']]
            self.assertEqual(clocks, sorted(clocks))
            previous = use['settled']
            for write in use['writes']:
                self.assertLessEqual(previous, write['start'])
                self.assertLessEqual(write['start'], write['end'])
                previous = write['end']
                method = write['name']
                mark = block[384+METHODS.index(method)]
                self.assertEqual(event['result']['default'][method], ['q0', 'q'+str(operation)])
                elapsed = previous-start
                cell = counts[method, mode, expected, changed]
                cell[outcome(mark, expected, changed, elapsed)] += 1
                cell['late'] += elapsed >= DEADLINE
                eligible = not changed or method in ('before', 'direct_before')
                on_start = write['start'] - start < DEADLINE
                wanted = expected_mark(method, mode, expected, opposite) if eligible and on_start else 0
                self.assertEqual(mark, wanted, (i, method, mode, changed))
        for method, mode, expected, changed in product(METHODS, FAULTS, range(1,7), bits):
            cell = counts[method, mode, expected, changed]
            self.assertEqual(sum(cell.values())-cell['late'], 25 if expected == 1 else 5)
        return counts
