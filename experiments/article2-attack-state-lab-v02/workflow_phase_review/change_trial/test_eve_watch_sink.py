"""Verify the hidden location history against the two directories at every reply."""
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


SCRIPT = Path(__file__).with_name('eve_watch_sink.py').resolve()
PATHS = ('local', 'review')


def uid():
    return uuid4().hex


def encode(row):
    return json.dumps(row).encode() + b'\n'


def jobs(index):
    session, tasks = uid(), (uid(), uid())
    return [dict(index=index, slot=i, session=session, task=tasks[i % 2],
                 version=i // 2 + 1, operation=uid(), root=uid()) for i in range(4)]


@contextmanager
def worker(root):
    with subprocess.Popen([sys.executable, '-B', '-u', str(SCRIPT)], cwd=root,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            yield p
        finally:
            if p.poll() is None:
                p.kill()


def exchange(peer, request):
    peer.stdin.write(encode(request))
    peer.stdin.flush()
    return peer.stdout.readline()


class WatchTests(unittest.TestCase):
    def test_complete_plan_and_hidden_history(self):
        with TemporaryDirectory() as folder, worker(folder) as p:
            root = Path(folder)
            seal = json.loads(p.stdout.readline())
            raw = (root / 'switches.jsonl').read_bytes()
            self.assertEqual(seal, dict(switches_sha256=sha256(raw).hexdigest()))
            plan = list(map(json.loads, raw.splitlines()))
            self.assertEqual([x['index'] for x in plan], list(range(256)))
            for name in ('draw', 'middle', 'later'):
                self.assertCountEqual([tuple(x[name]) for x in plan], product(range(4), repeat=4))
            log, custody, outcomes = [], [], []
            previous = -1
            for index in range(256):
                tasks = jobs(index)
                for pair in (tasks[:2], tasks[2:]):
                    locations, handles = {}, {}
                    for op, draw in (('open', 'draw'), ('step', 'middle'), ('finish', 'later')):
                        for item in pair:
                            slot = item['slot']
                            public = dict(item, op=op, nonce=uid())
                            request = dict(public)
                            if op == 'open':
                                locations[slot] = (index + slot) % 2
                                request['expected'] = PATHS[locations[slot]]
                            elif op == 'finish':
                                data = (4 * index + slot).to_bytes(12, 'big')
                                request['payload'] = data.hex()
                            line = exchange(p, request)
                            log.append(line)
                            reply = json.loads(line)
                            stamp = reply['local_ns']
                            self.assertGreater(stamp, previous)
                            previous = stamp
                            public.update(seq=len(log), local_ns=stamp)
                            locations[slot] ^= plan[index][draw][slot] == 0
                            at = PATHS[locations[slot]]
                            path = root / at / item['operation']
                            self.assertFalse((root / PATHS[1 - locations[slot]] / item['operation']).exists())
                            info = path.lstat()
                            handle = dict(dev=info.st_dev, ino=info.st_ino)
                            self.assertEqual(handles.setdefault(slot, handle), handle)
                            custody.append(dict(public, actual=at, **handle))
                            if op == 'finish':
                                self.assertEqual(reply, dict(public, sha256=sha256(data).hexdigest()))
                                self.assertEqual(path.read_bytes(), data)
                                outcomes.append(dict(item, actual=at, payload=data.hex(), **handle))
                            else:
                                self.assertEqual(info.st_size, 0)
                                self.assertEqual(reply, dict(request, seq=len(log), local_ns=stamp, **handle))
            for name in ('custody.jsonl', 'outcomes.jsonl'):
                self.assertFalse((root / name).exists())
            self.assertEqual(p.communicate(timeout=20), (b'', b''))
            self.assertEqual(p.returncode, 0)
            self.assertEqual((root / 'journal.jsonl').read_bytes(), b''.join(log))
            self.assertEqual((len(custody), len(outcomes)), (3072, 1024))
            for name, expected in (('custody.jsonl', custody), ('outcomes.jsonl', outcomes)):
                self.assertEqual(list(map(json.loads, (root / name).read_bytes().splitlines())), expected)

    def test_reject_out_of_sequence_ambiguous_or_incomplete_runs(self):
        a, b, _, _ = jobs(0)
        first = dict(a, op='open', nonce=uid(), expected='local')
        second = dict(b, op='open', nonce=uid(), expected='review')
        step = dict(a, op='step', nonce=uid())
        other = dict(b, op='step', nonce=uid())
        finish = dict(a, op='finish', nonce=uid(), payload='01' * 12)
        prefix = [first, second, step, other]
        for n, bad in [
                (0, dict(first, operation='../bad')), (0, dict(first, slot=False)),
                (1, dict(second, root=a['root'])), (1, step), (2, finish),
                (2, dict(step, task=b['task'])), (2, dict(step, nonce=first['nonce'])),
                (2, dict(step, payload='01' * 12)), (2, dict(step, expected='local')),
                (3, dict(other, operation=a['operation'])), (3, finish),
                (4, dict(finish, payload='ff')), (4, dict(finish, root=uid())), (4, None)]:
            with self.subTest(n=n), TemporaryDirectory() as folder, worker(folder) as p:
                self.assertTrue(p.stdout.readline())
                raw = b''.join(encode(r) for r in prefix[:n]) + (encode(bad) if bad else b'')
                out, err = p.communicate(raw, timeout=10)
                self.assertEqual((p.returncode, len(out.splitlines()), err), (1, n, b''))
                for name in ('custody.jsonl', 'outcomes.jsonl'):
                    self.assertFalse((Path(folder) / name).exists())

    def test_reject_replaced_directory_entry_while_descriptor_is_open(self):
        with TemporaryDirectory() as folder, worker(folder) as p:
            self.assertTrue(p.stdout.readline())
            a, b, _, _ = jobs(0)
            for item in (a, b):
                self.assertTrue(exchange(p, dict(item, op='open', nonce=uid(), expected='local')))
            path, = Path(folder).glob('*/' + a['operation'])
            path.rename(path.with_name(uid()))
            path.touch()
            self.assertEqual(p.communicate(encode(dict(a, op='step', nonce=uid())), timeout=10), (b'', b''))
            self.assertEqual(p.returncode, 1)
            for name in ('custody.jsonl', 'outcomes.jsonl'):
                self.assertFalse((Path(folder) / name).exists())
