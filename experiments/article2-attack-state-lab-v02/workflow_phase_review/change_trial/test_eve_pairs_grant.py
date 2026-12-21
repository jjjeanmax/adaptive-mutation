"""Local checks for the isolated pair grant and unchanged row sinks."""
from itertools import permutations
import json
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock
from uuid import uuid4


GRANT = Path(__file__).resolve().with_name('eve_pairs_grant.py')
STORE = GRANT.with_name('eve_rows_store.py')


def uid():
    return uuid4().hex


def requests():
    for _ in range(81):
        session, tasks = uid(), (uid(), uid())
        for version in (1, 2):
            for task in tasks:
                yield dict(session=session, task=task, version=version, operation=uid(), nonce=uid())


def execute(script, folder, messages):
    payload = b''.join(json.dumps(row).encode('ascii') + b'\n' for row in messages)
    return subprocess.run([sys.executable, '-I', '-B', '-u', str(script)], input=payload,
                          cwd=folder, capture_output=True, timeout=30)


class PairGrantTests(unittest.TestCase):
    def test_all_permutations_preserve_order_and_both_work_choices(self):
        assign = runpy.run_path(str(GRANT))['assign']
        for values in permutations(range(4)):
            for chosen in (0, 1):
                rng = Mock()
                rng.sample.return_value = list(values)
                rng.randrange.return_value = chosen
                pairs, active = assign(rng)
                rng.sample.assert_called_once_with(range(4), 4)
                rng.randrange.assert_called_once_with(2)
                self.assertEqual(pairs, [list(values[:2]), list(values[2:])])
                self.assertEqual(active, chosen)

    def test_grants_and_three_passive_sinks(self):
        messages = list(requests())
        self.assertEqual(len(messages), 324)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = execute(GRANT, root, messages)
            self.assertEqual((run.returncode, run.stderr), (0, b''))
            self.assertEqual(run.stdout, (root / 'journal.jsonl').read_bytes())
            grants = [json.loads(line) for line in run.stdout.splitlines()]
            previous = 0
            for seq, (req, row) in enumerate(zip(messages, grants, strict=True), 1):
                self.assertEqual(row, dict(req, seq=seq, local_ns=row['local_ns'],
                                           pairs=row['pairs'], active=row['active']))
                self.assertGreaterEqual(row['local_ns'], previous)
                previous = row['local_ns']
                self.assertIs(type(row['active']), int)
                self.assertIn(row['active'], (0, 1))
                self.assertEqual(list(map(len, row['pairs'])), [2, 2])
                positions = row['pairs'][0] + row['pairs'][1]
                self.assertTrue(all(type(i) is int for i in positions))
                self.assertEqual(sorted(positions), [0, 1, 2, 3])
            # Exercise three separate work directories, including empty deliveries.
            for channel in ('selected', 'other', 'empty'):
                folder = root / channel
                folder.mkdir()
                packets, outcomes = [], []
                for row in grants:
                    job = {k: row[k] for k in ('session', 'task', 'version', 'operation')}
                    index, value = row['pairs'][row['active'] ^ int(channel == 'other')]
                    content = ''
                    for part in (1, 2, 3):
                        base = (part - 1) * 64
                        products = [bytes(range(i, i + 4)).hex()
                                    for i in (base + index * 16, base + value * 16 + 12)]
                        if channel == 'empty':
                            products = []
                        packets.append(dict(job, part=part, products=products, nonce=uid()))
                        content += ''.join(products)
                    outcomes.append(dict(job, content=content))
                result = execute(STORE, folder, packets)
                self.assertEqual((result.returncode, result.stderr), (0, b''))
                self.assertEqual(result.stdout, (folder / 'journal.jsonl').read_bytes())
                self.assertEqual(len(result.stdout.splitlines()), 972)
                final = [json.loads(line) for line in (folder / 'final.jsonl').read_bytes().splitlines()]
                self.assertEqual(final, outcomes)

    def test_reject_incomplete_replayed_out_of_order_or_labelled_requests(self):
        first, second, third = list(requests())[:3]
        for prefix, bad in [
            ([first], []),
            ([], [third]),
            ([], [dict(first, active=1)]),
            ([], [dict(first, pairs=[[0, 1], [2, 3]])]),
            ([], [dict(first, mode='example')]),
            ([], [dict(first, version=True)]),
            ([], [dict(first, operation='../')]),
            ([first], [dict(second, nonce=first['nonce'])]),
            ([first], [dict(second, operation=first['operation'])]),
            ([first], [dict(first, operation=uid(), nonce=uid())]),
            ([first, second], [dict(third, version=1, task=uid())]),
        ]:
            with self.subTest(bad=bad), TemporaryDirectory() as tmp:
                result = execute(GRANT, tmp, prefix + bad)
                self.assertEqual((result.returncode, result.stderr), (1, b''))
                self.assertEqual(len(result.stdout.splitlines()), len(prefix))
