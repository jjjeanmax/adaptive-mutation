"""Recount the two exercises from primary rows. No estimator or saved summaries."""
from collections import Counter
from contextlib import closing
from itertools import product
import json
from pathlib import Path
import sqlite3
import unittest


HERE = Path(__file__).resolve().parent
MODES = ('clean', 'one_order', 'no_order', 'other_order', 'one_use', 'both_use', 'both_order')


def database(folder, name):
    uri = (folder / (name + '.sqlite')).as_uri() + '?mode=ro&immutable=1'
    return closing(sqlite3.connect(uri, uri=True))


class Outcomes(unittest.TestCase):
    def test_primary_outcomes(self):
        for node in ('observed', 'observed_mtd'):
            with self.subTest(node=node):
                self.recount(HERE / node)

    def recount(self, folder):
        with database(folder, 'owner') as owner, database(folder, 'service') as service:
            orders = {tx: (dest, at, i) for tx, dest, at, i in owner.execute('SELECT * FROM orders')}
            cells = {tx: (dest, json.loads(out), at)
                     for tx, dest, out, at in service.execute('SELECT * FROM cells')}
            answers = {tx: (seq, json.loads(raw))
                       for tx, seq, raw in service.execute('SELECT * FROM decisions')}
            history = service.execute('SELECT * FROM history ORDER BY seq').fetchall()
        self.assertEqual(orders.keys(), cells.keys())
        self.assertEqual(orders.keys(), answers.keys())
        self.assertEqual(len(orders), 1120)
        # Determine survival from the last preceding slot write, never from
        # the planned replacement bit or the reason given by the consumer.
        slots, started, replaced, checked = {}, {}, {}, {}
        previous = -1
        for number, (seq, slot, raw, kind, at) in enumerate(history, 1):
            self.assertEqual(seq, number)
            self.assertLessEqual(previous, at)
            previous = at
            call = json.loads(raw)
            self.assertEqual(call[5], slot)
            if kind == 'check':
                self.assertEqual(call, slots[slot])
                checked[seq] = (call, at)
                continue
            if kind == 'begin':
                self.assertNotIn(call[3], started)
                started[call[3]] = (call, at)
            else:
                self.assertEqual(kind, 'replace')
                old = slots[slot]
                self.assertEqual(call[:3], old[:3])
                self.assertNotIn(call[3], orders)
                self.assertEqual(call[4], old[4]+1)
                replaced[old[3]] = at
            self.assertEqual(call[6], slots[slot][6]+1 if slot in slots else 1)
            slots[slot] = call
        self.assertEqual((len(started), len(checked), len(replaced), len(slots)), (1120, 1120, 560, 2))
        grid = json.loads((folder/'grid.json').read_bytes())
        issued = list(map(json.loads, (folder/'issued.jsonl').read_bytes().splitlines()))
        applied = list(map(json.loads, (folder/'applied.jsonl').read_bytes().splitlines()))
        self.assertEqual((len(grid), len(issued), len(applied)), (560, 1120, 1120))
        counts, pairs, cases = Counter(), Counter(), Counter()
        phases = ['q'+str(i) for i in range(6)]
        for pos, entry in enumerate(issued):
            index, side = divmod(pos, 2)
            after = applied[pos]
            packet = entry['packet']
            key = packet['key']
            tx = key[3]
            first, opened = started.pop(tx)
            wanted, approved, position = orders[tx]
            actual, result, written = cells[tx]
            seq, answer = answers[tx]
            latest, stamp = checked.pop(seq)
            self.assertEqual((index, index, index), (entry['index'], after['index'], position))
            self.assertEqual((tx, first, seq, latest, stamp, answer),
                             (after['tx'], key, after['seq'], after['binding'], after['checked'], after['answer']))
            changed = tx in replaced
            self.assertEqual(changed, latest != first)
            times = [packet['begin'], approved, opened, entry['obs']['seen'], written,
                     packet['answer']['tick'], packet['issued'], after['received'],
                     replaced.get(tx, after['received']), after['cut'], stamp, after['committed']]
            self.assertEqual(times, sorted(times))
            self.assertLess(times[-1] - times[0], 250_000_000)
            if side:
                # Both calls were pending before the first result was stored.
                # Both estimates were delivered before either slot changed.
                ranks = [left_approved, approved, left_opened, opened, left_written, written,
                         issued[pos-1]['packet']['answer']['tick'], after['received'],
                         *(replaced[t] for t in (left_tx, tx) if t in replaced), applied[pos-1]['cut']]
                self.assertEqual(ranks, sorted(ranks))
                self.assertLessEqual(applied[pos-1]['received'], packet['answer']['tick'])
                self.assertLessEqual(applied[pos-1]['committed'], after['cut'])
            else:
                left_tx, left_approved, left_opened, left_written = tx, approved, opened, written
                if pos:
                    self.assertLessEqual(applied[pos-1]['committed'], times[0])

            # Recover the exercise role before consulting the planned factors.
            if len(result) == 1:
                mechanism = 2 if result[0] is True else 1
            else:
                mechanism = {'match': 3, 'peer': 4, 'copy': 5}[result[0]]
            target = phases[mechanism if wanted != actual else 0]
            mode = grid[index]['fault']
            mismatch = wanted != actual
            if not side:
                left = mechanism, mismatch, changed, target
            else:
                self.assertEqual(left[0], mechanism)
                pairs[left[3] == target] += 1
                cases[mechanism, mode, left[1], mismatch, left[2], changed] += 1
            pre = packet['answer']['phases']
            self.assertEqual(entry['public']['phases'], ['q0', phases[mechanism]])
            self.assertEqual(answer['phases'], phases if changed else pre)
            self.assertIs(answer['automatic_defender_action_authorized'], False)
            counts[changed, 'correct'] += pre == [target]
            counts[changed, 'excluded'] += target not in pre
            counts[changed, 'ambiguous'] += len(pre) > 1 and target in pre
            if mode == 'clean':
                self.assertEqual(pre, [target])
            elif mode in ('both_order', 'both_use'):
                self.assertEqual(len(pre), 1)
                self.assertNotIn(target, pre)
            else:
                self.assertEqual(pre, ['q0', phases[mechanism]])
        self.assertEqual(pairs, {True: 280, False: 280})
        bits = (False, True)
        self.assertEqual(cases, Counter(product(range(1, 6), MODES, bits, bits, bits, bits)))
        for changed in bits:
            self.assertEqual([counts[changed, k] for k in ('correct','excluded','ambiguous')], [80,160,320])
        self.assertFalse(started or checked)
