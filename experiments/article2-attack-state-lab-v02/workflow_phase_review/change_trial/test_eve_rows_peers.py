"""Exercise both standalone JSONL peers with synthetic requests in private directories."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4


def uid():
    return uuid4().hex


def cmd(peer):
    return [sys.executable, '-I', '-B', '-u', str(Path(__file__).resolve().with_name('eve_rows_' + peer + '.py'))]


def wire(row):
    return json.dumps(row).encode('ascii') + b'\n'


def assignment():
    return dict(session=uid(), task=uid(), version=1, operation=uid())


def fields(part):
    start = (part - 1) * 64
    return [bytes(range(i, i + 4)).hex() for i in (start + 60, start)]


def packet(job, part):
    return dict(job, part=part, products=fields(part), nonce=uid())


def fixture():
    grants, stores = [], []
    for _ in range(81):
        session = uid()
        tasks = [uid(), uid()]
        for version in (1, 2):
            jobs = [dict(session=session, task=t, version=version, operation=uid()) for t in tasks]
            grants.extend(dict(j, nonce=uid()) for j in jobs)
            for part in (1, 2, 3):
                for i, job in enumerate(jobs):
                    req = packet(job, part)
                    if version == 2 and i == 0:
                        req['products'] = []
                    elif version == 1 and i == 0:
                        req['products'] = req['products'][:3 - part]
                    stores.append(req)
    return grants, stores


class RowsPeersTests(unittest.TestCase):
    def test_interleaving_and_final_files(self):
        grants, stores = fixture()
        self.assertEqual((len(grants), len(stores)), (324, 972))
        for peer, messages in (('grant', grants), ('store', stores)):
            with self.subTest(peer=peer), TemporaryDirectory() as tmp:
                root = Path(tmp)
                run = subprocess.run(cmd(peer), cwd=tmp, input=b''.join(map(wire, messages)),
                                     capture_output=True, timeout=30)
                self.assertEqual((run.returncode, run.stderr), (0, b''))
                self.assertEqual((root / 'journal.jsonl').read_bytes(), run.stdout)
                previous = 0
                expected = {}
                for seq, (req, raw) in enumerate(zip(messages, run.stdout.splitlines(), strict=True), 1):
                    reply = json.loads(raw)
                    self.assertGreaterEqual(reply['local_ns'], previous)
                    previous = reply['local_ns']
                    row = dict(req, seq=seq, local_ns=previous)
                    if peer == 'grant':
                        allowed = reply['allowed']
                        self.assertEqual(len(allowed), 2)
                        self.assertEqual(allowed, sorted(set(allowed)))
                        self.assertTrue(all(type(n) is int and 0 <= n < 4 for n in allowed))
                        row['allowed'] = allowed
                    else:
                        row['stored'] = row.pop('products')
                        op = req['operation']
                        expected[op] = expected.get(op, '') + ''.join(req['products'])
                    self.assertEqual(reply, row)
                if peer == 'store':
                    final = (root / 'final.jsonl').read_bytes().splitlines()
                    self.assertEqual(len(final), 324)
                    for grant, raw in zip(grants, final, strict=True):
                        op = grant['operation']
                        identity = {k: v for k, v in grant.items() if k != 'nonce'}
                        self.assertEqual(json.loads(raw), dict(identity, content=expected[op]))
                        self.assertEqual((root / 'objects' / op).read_bytes().hex(), expected[op])

    def rejected(self, peer, prefix, bad=b''):
        with TemporaryDirectory() as tmp:
            run = subprocess.run(cmd(peer), cwd=tmp, input=b''.join(map(wire, prefix)) + bad,
                                 capture_output=True, timeout=10)
            self.assertEqual((run.returncode, run.stderr), (1, b''))
            self.assertEqual(len(run.stdout.splitlines()), len(prefix))
            self.assertFalse((Path(tmp) / 'final.jsonl').exists())

    def test_binding_and_framing(self):
        job = assignment()
        for peer, first in (('grant', dict(job, nonce=uid())), ('store', packet(job, 1))):
            self.rejected(peer, [first])
            for bad in (dict(first, version=True), dict(first, version=2), dict(first, session='../'),
                        dict(first, unexpected=True), dict(first, operation=first['nonce'])):
                self.rejected(peer, [], wire(bad))
            self.rejected(peer, [], wire(first).replace(b'{', b'{"version":1,'))
            self.rejected(peer, [], wire(first).rstrip())
            for bad in (dict(first, nonce=uid()), dict(first, task=uid(), operation=uid()),
                        dict(first, task=uid(), nonce=uid()), dict(first, nonce=uid(), operation=uid()),
                        dict(first, session=uid(), operation=uid(), nonce=uid())):
                self.rejected(peer, [first], wire(bad))
            second = dict(first, task=uid(), operation=uid(), nonce=uid())
            self.rejected(peer, [first, second], wire(dict(second, task=uid(), operation=uid(), nonce=uid())))

    def test_bad_products_or_order(self):
        job = assignment()
        one, two, last = (packet(job, i) for i in (1, 2, 3))
        for items in (None, '00010203', ['00010203'] * 2, [1], ['00'], ['01020304'],
                      ['04050607'], ['ffffffzz'], fields(2), fields(1) + ['10111213']):
            self.rejected('store', [], wire(dict(one, products=items)))
        self.rejected('store', [], wire(dict(one, part=True)))
        self.rejected('store', [], wire(two))
        self.rejected('store', [one], wire(last))
        self.rejected('store', [one], wire(dict(two, operation=uid())))
        self.rejected('store', [one], wire(dict(two, nonce=one['nonce'])))
        self.rejected('store', [one, two, last], wire(dict(last, nonce=uid())))

    def test_tampering_before_final(self):
        _, messages = fixture()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with subprocess.Popen(cmd('store'), cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer:
                try:
                    for m in messages:
                        peer.stdin.write(wire(m))
                        peer.stdin.flush()
                        self.assertTrue(peer.stdout.readline())
                    (root / 'objects' / messages[0]['operation']).write_bytes(b'damaged')
                    peer.communicate(timeout=10)
                    self.assertEqual(peer.returncode, 1)
                    self.assertFalse((root / 'final.jsonl').exists())
                finally:
                    if peer.poll() is None:
                        peer.kill()
