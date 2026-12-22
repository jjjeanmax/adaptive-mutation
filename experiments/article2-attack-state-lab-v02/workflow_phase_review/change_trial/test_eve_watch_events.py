"""Replay kernel records portably. Exercise the real watcher on Linux."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from . import eve_watch_events as w


WATCHES = {9: 'local', 12: 'review'}
CMD = [sys.executable, '-I', '-B', '-u', str(Path(w.__file__).resolve())]


def uid():
    return uuid4().hex


def packet(mask, token, wd=9, cookie=0):
    return w.HEADER.pack(wd, mask, cookie, 48) + token.encode('ascii') + bytes(16)


def move(token, cookie, source=9, target=12):
    return packet(w.IN_MOVED_FROM, token, source, cookie) + packet(w.IN_MOVED_TO, token, target, cookie)


def line():
    return (json.dumps(dict(op='drain', nonce=uid())) + '\n').encode()


class EventTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.left = self.root / 'local'
        self.right = self.root / 'review'
        self.left.mkdir()
        self.right.mkdir()
        self.a, self.b = uid(), uid()
        self.initial = w.directories(self.root)
        self.create = packet(w.IN_CREATE, self.a) + packet(w.IN_CREATE, self.b)

    def start(self):
        observer = w.Observation(self.root, self.initial)
        for token in (self.a, self.b):
            (self.left / token).touch()
        result = observer.drain(w.parse(self.create, WATCHES))
        for token, event in zip((self.a, self.b), result):
            info = (self.left / token).lstat()
            self.assertEqual(event, dict(operation=token, previous=None, current='local',
                                         dev=info.st_dev, ino=info.st_ino, cookie=0))
        return observer

    def test_exact_prior_object_and_two_changes(self):
        obs = self.start()
        for token in (self.b, self.a):
            (self.left / token).rename(self.right / token)
        events = obs.drain(w.parse(move(self.b, 15) + move(self.a, 16), WATCHES))
        self.assertEqual([x['operation'] for x in events], [self.b, self.a])
        (self.right / self.a).rename(self.left / self.a)
        event, = obs.drain(w.parse(move(self.a, 17, 12, 9), WATCHES))
        self.assertEqual((event['previous'], event['current'], event['cookie']), ('review', 'local', 17))
        with self.assertRaises(ValueError):
            obs.finish()

    def test_truncation_overflow_delete_directory_and_bad_names(self):
        for raw in [self.create[:-1], self.create[:9], self.create[:-1] + b'X',
                    w.HEADER.pack(-1, w.IN_Q_OVERFLOW, 0, 0), packet(w.IN_DELETE, self.a),
                    packet(w.IN_ISDIR | w.IN_CREATE, self.a), packet(w.IN_CREATE, self.a, 13),
                    packet(w.IN_CREATE, self.b, cookie=1), packet(w.IN_CREATE, '../' + 'a' * 29),
                    packet(w.IN_MOVED_FROM, self.b), packet(w.IN_MOVE_SELF, self.a)]:
            with self.assertRaises(ValueError):
                w.parse(raw, WATCHES)

    def test_request_has_no_ids_or_repeated_nonces(self):
        used, valid = set(), line()
        w.request(valid, used)
        for bad in [valid, valid[:-3] + b'!"}\n', line()[:-2] + b', "operation": null}\n',
                    line()[:-2] + b', "op":"drain"}\n', line()[:-1], b' ' * 2048 + line()]:
            with self.assertRaises(ValueError):
                w.request(bad, used)

    def test_missing_duplicate_cookie_wrong_token_and_invisible_move(self):
        for raw in [move(self.a, 1)[:64], move(self.a, 1)[64:], move(self.a, 2, 12, 9),
                    move(self.a, 1)[:64] + move(self.b, 1)[64:], move(self.a, 1) + move(self.b, 1),
                    move(self.a, 1) + move(self.a, 2), move(uid(), 5), move(self.a, 1)]:
            with self.assertRaises(ValueError):
                self.start().drain(w.parse(raw, WATCHES))
        observer = self.start()
        self.assertEqual(observer.drain([]), [])
        (self.left / self.a).rename(self.right / self.a)
        with self.assertRaises(ValueError):
            observer.drain([])

    def test_rename_with_replaced_inode(self):
        obs = self.start()
        (self.left / self.a).rename(self.root / self.a)
        (self.right / self.a).touch()
        with self.assertRaises(ValueError):
            obs.drain(w.parse(move(self.a, 7), WATCHES))

    @unittest.skipUnless(sys.platform.startswith('linux'), 'real inotify on Linux')
    def test_linux_real_moves_and_sealed_journal(self):
        lines = []
        with subprocess.Popen(CMD, cwd=self.root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as p:
            def drain():
                payload = line()
                p.stdin.write(payload)
                p.stdin.flush()
                lines.append(p.stdout.readline())
                reply = json.loads(lines[-1])
                self.assertEqual(reply['seq'], len(lines))
                self.assertEqual(reply['nonce'], json.loads(payload)['nonce'])
                return reply['events']

            try:
                self.assertEqual(json.loads(p.stdout.readline()), {'ready': True})
                for i in range(512):
                    a, b = uid(), uid()
                    with (self.left / a).open('xb') as first, (self.right / b).open('xb') as second:
                        self.assertEqual([v['operation'] for v in drain()], [a, b])
                        (self.right / b).rename(self.left / b)
                        (self.left / a).rename(self.right / a)
                        events = drain()
                        self.assertEqual([v['operation'] for v in events], [b, a])
                        if i % 2:
                            (self.left / b).rename(self.right / b)
                        first.write(b'A' * 12)
                        second.write(b'B' * 12)
                    self.assertEqual([v['operation'] for v in drain()], [b] if i % 2 else [])
                self.assertEqual(p.communicate(timeout=10), (b'', b''))
                self.assertEqual(p.returncode, 0)
            finally:
                if p.poll() is None:
                    p.kill()
        self.assertEqual((self.root / 'events.jsonl').read_bytes(), b''.join(lines))

    @unittest.skipUnless(sys.platform.startswith('linux'), 'real inotify on Linux')
    def test_linux_refuses_existing_content(self):
        (self.left / self.a).touch()
        completed = subprocess.run(CMD, cwd=self.root, input=b'', capture_output=True, timeout=10)
        self.assertEqual((completed.returncode, completed.stdout), (1, b''))
        self.assertFalse((self.root / 'events.jsonl').exists())
