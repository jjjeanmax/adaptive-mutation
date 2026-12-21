"""Local subprocess checks for the isolated serial fixture."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID, uuid4


CMD = [sys.executable, '-I', '-B', '-u', str(Path(__file__).resolve().with_name('eve_serial_peer.py'))]


def message(key, op, **extra):
    return dict(session=key[0], task=key[1], op=op, nonce=uuid4().hex, **extra)


def wire(req):
    return json.dumps(req).encode('ascii') + b'\n'


class SerialPeerTests(unittest.TestCase):
    def test_interleaved_tasks(self):
        session = uuid4().hex
        keys = [(session, uuid4().hex) for _ in range(2)]
        resources = ('directory', 'file')
        issued = set()
        history = []
        with TemporaryDirectory() as temp:
            root = Path(temp)
            journal = root / 'journal.jsonl'
            with subprocess.Popen(CMD, cwd=temp, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer:
                try:
                    def exchange(req, **expected):
                        peer.stdin.write(wire(req))
                        peer.stdin.flush()
                        raw = peer.stdout.readline()
                        self.assertTrue(raw.endswith(b'\n') and not raw.endswith(b'\r\n'))
                        got = json.loads(raw)
                        self.assertEqual(raw, journal.read_bytes().splitlines(keepends=True)[-1])
                        stamp = got['local_ns']
                        self.assertIs(type(stamp), int)
                        self.assertGreaterEqual(stamp, history[-1]['local_ns'] if history else 0)
                        if req['op'] == 'begin':
                            token = got['operation']
                            self.assertEqual(UUID(hex=token).version, 4)
                            self.assertEqual(UUID(hex=token).hex, token)
                            self.assertNotIn(token, issued)
                            issued.add(token)
                            expected['operation'] = token
                        self.assertEqual(got, dict(req, local_ns=stamp, seq=len(history) + 1, **expected))
                        history.append(got)
                        return got.get('operation')

                    for version in (1, 2):
                        operations = {}
                        for key, resource in zip(keys, resources):
                            token = exchange(message(key, 'begin', resource=resource), version=version, parts=0)
                            operations[key] = dict(operation=token, version=version, resource=resource)
                        for part in range(3):
                            for key, current in operations.items():
                                exchange(message(key, 'current'), parts=part, **current)
                                data = (f'part{part}'.encode() if current['resource'] == 'directory'
                                        else bytes(range(64 * part, 64 * part + 64)))
                                exchange(message(key, 'read'), parts=part + 1,
                                         sha256=hashlib.sha256(data).hexdigest(), **current)
                        resources = resources[::-1]
                    for key in keys:
                        exchange(message(key, 'close'))
                    peer.stdin.close()
                    self.assertEqual(peer.wait(timeout=5), 0)
                    self.assertEqual(peer.stdout.read(), b'')
                finally:
                    if peer.poll() is None:
                        peer.kill()
            saved = journal.read_bytes()
            self.assertEqual(list(map(json.loads, saved.splitlines())), history)
            for name in ('part0', 'part1', 'part2'):
                self.assertEqual((root / 'pages' / name).read_bytes(), bytes(range(192)))
            retry = subprocess.run(CMD, cwd=temp, input=b'', capture_output=True, timeout=5)
            self.assertNotEqual(retry.returncode, 0)
            self.assertEqual(journal.read_bytes(), saved)

    def test_invalid_requests(self):
        key = (uuid4().hex, uuid4().hex)

        def packet(op, **extra):
            return wire(message(key, op, **extra))

        start = packet('begin', resource='file')
        full = start + b''.join(packet('read') for _ in range(3))
        both = full + packet('begin', resource='file') + b''.join(packet('read') for _ in range(3))
        closed = both + packet('close')
        invalid = [
            (b'', packet('current')), (b'', packet('begin')), (b'', packet('begin', resource='../file')),
            (b'', start.replace(b'{', b'{"op":"begin",')), (b'', b' ' * 1024 + start),
            (b'', start.rstrip()), (b'', start.replace(key[1].encode(), b'f' * 32)),
            (start, packet('begin', resource='file')), (start, packet('current', operation=uuid4().hex)),
            (start, wire(dict(message(key, 'current'), nonce=json.loads(start)['nonce']))),
            (start, packet('close')), (start, b''), (full, packet('current')), (full, packet('read')),
            (full, packet('close')), (both, packet('begin', resource='directory')),
            (closed, packet('begin', resource='directory')), (closed, packet('close')),
        ]
        for i, (prefix, bad) in enumerate(invalid):
            with self.subTest(case=i), TemporaryDirectory() as temp:
                proc = subprocess.run(CMD, cwd=temp, input=prefix + bad, capture_output=True, timeout=5)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(proc.stderr, b'')
                self.assertEqual(len(proc.stdout.splitlines()), len(prefix.splitlines()))
                self.assertEqual(proc.stdout, (Path(temp) / 'journal.jsonl').read_bytes())


if __name__ == '__main__':
    unittest.main()
