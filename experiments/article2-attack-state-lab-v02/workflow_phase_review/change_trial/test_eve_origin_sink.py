"""Local subprocess tests of the hidden routing plan and filesystem outcomes."""
from contextlib import contextmanager
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from .eve_origin_sink import read_back


SCRIPT = Path(__file__).resolve().with_name('eve_origin_sink.py')
CMD = [sys.executable, '-I', '-B', '-u', str(SCRIPT)]


def uid():
    return uuid4().hex


def packets():
    for index in range(256):
        session, tasks = uid(), [uid(), uid()]
        for slot in range(4):
            payload = (4 * index + slot).to_bytes(12, 'big')
            yield dict(index=index, slot=slot, session=session, task=tasks[slot % 2],
                       version=1 + slot // 2, operation=uid(), root=uid(), nonce=uid(),
                       expected=('local', 'review')[(index + slot) % 2], payload=payload.hex())


def encode(row):
    return json.dumps(row).encode() + b'\n'


@contextmanager
def process(folder):
    with subprocess.Popen(CMD, cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as sink:
        try:
            yield sink
        finally:
            if sink.poll() is None:
                sink.kill()


class OriginSinkTests(unittest.TestCase):
    def test_complete_plan_hidden_replies_and_verified_outcomes(self):
        with TemporaryDirectory() as folder, process(folder) as sink:
            root = Path(folder)
            seal = json.loads(sink.stdout.readline())
            raw = (root / 'switches.jsonl').read_bytes()
            self.assertEqual(seal, dict(switches_sha256=sha256(raw).hexdigest()))
            plan = [json.loads(line) for line in raw.splitlines()]
            self.assertEqual([x['index'] for x in plan], list(range(256)))
            self.assertCountEqual([tuple(x['draw']) for x in plan], product(range(4), repeat=4))
            responses, finals = [], []
            previous = -1
            for seq, request in enumerate(packets(), 1):
                sink.stdin.write(encode(request))
                sink.stdin.flush()
                responses.append(sink.stdout.readline())
                reply = json.loads(responses[-1])
                expected, payload = request.pop('expected'), request.pop('payload')
                stamp = reply['local_ns']
                self.assertGreater(stamp, previous)
                previous = stamp
                digest = sha256(bytes.fromhex(payload)).hexdigest()
                self.assertEqual(reply, dict(request, seq=seq, local_ns=stamp, sha256=digest))
                swapped = plan[request['index']]['draw'][request['slot']] == 0
                actual = ('local', 'review')[(expected == 'review') ^ swapped]
                request.pop('nonce')
                finals.append(dict(request, actual=actual, payload=payload))
                self.assertEqual((root / actual / request['operation']).read_bytes().hex(), payload)
            self.assertFalse((root / 'outcomes.jsonl').exists())
            self.assertEqual(sink.communicate(timeout=15), (b'', b''))
            self.assertEqual(sink.returncode, 0)
            self.assertEqual((root / 'journal.jsonl').read_bytes(), b''.join(responses))
            outputs = (root / 'outcomes.jsonl').read_bytes()
            self.assertEqual([json.loads(line) for line in outputs.splitlines()], finals)
            self.assertEqual(sum(len(list((root / k).iterdir())) for k in ('local', 'review')), 1024)
            again = subprocess.run(CMD, cwd=folder, input=b'', capture_output=True, timeout=10)
            self.assertEqual((again.returncode, again.stdout), (1, b''))
            self.assertEqual((root / 'outcomes.jsonl').read_bytes(), outputs)

    def test_no_outcome_on_invalid_coordinates_nonce_or_partial_run(self):
        first, second, third = list(packets())[:3]
        changes = [dict(index=1), dict(slot=2), dict(slot=True), dict(version=True), dict(expected='other'),
                   dict(payload='00' * 13), dict(payload='gg' * 12), dict(session=uid()), dict(role=0)]
        changes += [{k: first[k]} for k in ('root', 'task', 'operation', 'nonce')]
        for change in changes:
            with self.subTest(change=change), TemporaryDirectory() as folder:
                raw = encode(first) + encode(dict(second, **change))
                result = subprocess.run(CMD, cwd=folder, input=raw, capture_output=True, timeout=10)
                self.assertEqual((result.returncode, result.stderr), (1, b''))
                self.assertEqual(len(result.stdout.splitlines()), 2)
                self.assertFalse((Path(folder) / 'outcomes.jsonl').exists())
        for suffix in (b'', encode(dict(third, task=second['task'])), b'{"a":0,"a":1}\n'):
            with TemporaryDirectory() as folder:
                result = subprocess.run(CMD, cwd=folder, input=encode(first) + encode(second) + suffix,
                                        capture_output=True, timeout=10)
                self.assertEqual((result.returncode, len(result.stdout.splitlines())), (1, 3))
                self.assertFalse((Path(folder) / 'outcomes.jsonl').exists())

    def test_readback_uses_actual_directory_and_checks_all_bytes(self):
        for case in ('valid', 'changed', 'extra', 'absent', 'duplicate'):
            with self.subTest(case=case), TemporaryDirectory() as folder:
                root = Path(folder)
                for name in ('local', 'review'):
                    (root / name).mkdir()
                operation = uid()
                data = bytes(range(12))
                records = [(dict(operation=operation), sha256(data).hexdigest())]
                if case != 'absent':
                    (root / 'review' / operation).write_bytes(data[::-1] if case == 'changed' else data)
                if case in ('duplicate', 'extra'):
                    (root / 'local' / (operation if case == 'duplicate' else uid())).write_bytes(data)
                if case == 'valid':
                    self.assertEqual(json.loads(read_back(records, root)),
                                     dict(operation=operation, actual='review', payload=data.hex()))
                else:
                    with self.assertRaises(ValueError):
                        read_back(records, root)
