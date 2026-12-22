"""Local pipe test of paired handles, pre-write observation and final placement."""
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


HERE = Path(__file__).resolve().parent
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
def worker(root, mode):
    script = HERE / ('eve_handle_' + mode + '.py')
    with subprocess.Popen([sys.executable, '-I', '-B', '-u', str(script)], cwd=root,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            yield p
        finally:
            if p.poll() is None:
                p.kill()


def exchange(peer, request, journal):
    peer.stdin.write(encode(request))
    peer.stdin.flush()
    line = peer.stdout.readline()
    if not line:
        raise ValueError('missing reply at ' + str(len(journal) + 1))
    journal.append(line)
    row = json.loads(line)
    stamp = row.pop('local_ns')
    if row.pop('seq') != len(journal) or stamp <= peer.previous:
        raise ValueError('incorrect sequence or local clock')
    peer.previous = stamp
    return row


class HandleTests(unittest.TestCase):
    def test_complete_plan_two_open_files_and_post_commit_verification(self):
        with TemporaryDirectory() as folder, worker(folder, 'sink') as sink:
            root = Path(folder)
            seal = json.loads(sink.stdout.readline())
            raw = (root / 'switches.jsonl').read_bytes()
            self.assertEqual(seal, dict(switches_sha256=sha256(raw).hexdigest()))
            plan = [json.loads(line) for line in raw.splitlines()]
            self.assertEqual([x['index'] for x in plan], list(range(256)))
            for name in ('draw', 'later'):
                self.assertCountEqual([tuple(x[name]) for x in plan], product(range(4), repeat=4))
            log, audit_log, expected_outcomes = [], [], []
            sink.previous = -1
            with worker(folder, 'audit') as audit:
                audit.previous = -1
                for index in range(256):
                    tasks = jobs(index)
                    for pair in (tasks[:2], tasks[2:]):
                        locations = {}
                        for item in pair:
                            slot = item['slot']
                            target = (index + slot) % 2
                            request = dict(item, op='open', expected=PATHS[target], nonce=uid())
                            opened = exchange(sink, request, log)
                            initial = target ^ (plan[index]['draw'][slot] == 0)
                            path = root / PATHS[initial] / item['operation']
                            info = path.lstat()
                            self.assertEqual(info.st_size, 0)
                            handle = dict(dev=info.st_dev, ino=info.st_ino)
                            self.assertEqual(opened, dict(request, **handle))
                            locations[slot] = initial, handle
                        for item in pair:
                            request = dict(item, op='audit', nonce=uid())
                            initial, handle = locations[item['slot']]
                            observed = exchange(audit, request, audit_log)
                            self.assertEqual(observed, dict(request, directory=PATHS[initial], **handle))
                        for item in pair:
                            slot = item['slot']
                            data = (4 * index + slot).to_bytes(12, 'big')
                            request = dict(item, op='finish', nonce=uid())
                            recorded = exchange(sink, dict(request, payload=data.hex()), log)
                            self.assertEqual(recorded, dict(request, sha256=sha256(data).hexdigest()))
                            initial, handle = locations[slot]
                            actual = initial ^ (plan[index]['later'][slot] == 0)
                            dest = root / PATHS[actual] / item['operation']
                            self.assertEqual(dest.read_bytes(), data)
                            self.assertEqual((dest.stat().st_dev, dest.stat().st_ino), (handle['dev'], handle['ino']))
                            expected_outcomes.append(dict(item, actual=PATHS[actual], payload=data.hex(), **handle))
                self.assertFalse((root / 'outcomes.jsonl').exists())
                self.assertEqual(audit.communicate(timeout=10), (b'', b''))
                self.assertEqual(audit.returncode, 0)
            self.assertEqual(sink.communicate(timeout=15), (b'', b''))
            self.assertEqual(sink.returncode, 0)
            self.assertEqual((root / 'journal.jsonl').read_bytes(), b''.join(log))
            self.assertEqual((root / 'handle_audit.jsonl').read_bytes(), b''.join(audit_log))
            rows = (root / 'outcomes.jsonl').read_bytes().splitlines()
            self.assertEqual([json.loads(r) for r in rows], expected_outcomes)

    def test_invalid_transitions_and_foreign_handles(self):
        a, b, _, _ = jobs(0)
        first = dict(a, op='open', nonce=uid(), expected='local')
        second = dict(b, op='open', nonce=uid(), expected='review')
        finish = dict(a, op='finish', nonce=uid(), payload='01' * 12)
        for prefix, bad in [
                ([], dict(first, role=0)), ([], dict(first, version=True)),
                ([], dict(first, operation='../bad')), ([], dict(first, expected='other')),
                ([first], finish), ([first], dict(second, root=a['root'])),
                ([first], dict(second, task=a['task'])), ([first], dict(second, nonce=first['nonce'])),
                ([first, second], dict(finish, operation=b['operation'])),
                ([first, second], dict(finish, root=uid())), ([first, second], dict(finish, payload='0f')),
                ([first, second], dict(finish, expected='local')), ([first, second], None)]:
            with self.subTest(prefix=len(prefix)), TemporaryDirectory() as folder, worker(folder, 'sink') as p:
                self.assertTrue(p.stdout.readline())
                raw = b''.join(encode(r) for r in prefix) + (encode(bad) if bad else b'')
                out, err = p.communicate(raw, timeout=10)
                self.assertEqual((p.returncode, len(out.splitlines()), err), (1, len(prefix), b''))
                self.assertFalse((Path(folder) / 'outcomes.jsonl').exists())

    def test_auditor_requires_both_empty_handles_without_sink_metadata(self):
        a, b, _, _ = jobs(0)
        for case in ('valid_prefix', 'missing', 'nonempty', 'duplicate', 'extra_field',
                     'bad_id', 'duplicate_nonce', 'moved', 'closed'):
            with self.subTest(case=case), TemporaryDirectory() as folder, worker(folder, 'audit') as p:
                root = Path(folder)
                for name in PATHS:
                    (root / name).mkdir()
                left, right = root / 'local' / a['operation'], root / 'review' / b['operation']
                left.touch()
                if case != 'missing':
                    right.write_bytes(b'X' if case == 'nonempty' else b'')
                if case == 'duplicate':
                    (root / 'review' / a['operation']).touch()
                first = dict(a, op='audit', nonce=uid())
                second = dict(b, op='audit', nonce=uid())
                if case == 'extra_field':
                    first['expected'] = 'review'
                if case == 'bad_id':
                    first['task'] = '../other'
                if case in ('valid_prefix', 'duplicate_nonce', 'moved', 'closed'):
                    p.stdin.write(encode(first))
                    p.stdin.flush()
                    self.assertEqual(json.loads(p.stdout.readline())['directory'], 'local')
                    if case == 'moved':
                        left.rename(root / 'review' / left.name)
                    if case == 'closed':
                        left.write_bytes(b'finished')
                    if case == 'duplicate_nonce':
                        second['nonce'] = first['nonce']
                    raw = encode(second)
                else:
                    raw = encode(first)
                out, err = p.communicate(raw, timeout=10)
                # Even a correct local pair is not a complete series.
                self.assertEqual((p.returncode, len(out.splitlines()), err),
                                 (1, int(case == 'valid_prefix'), b''))
