"""Exercise the synthetic product peer as a standalone subprocess."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID, uuid4


CMD = [sys.executable, '-I', '-B', '-u', str(Path(__file__).resolve().with_name('eve_product_peer.py'))]


def packet(job, *, lane=0, version=1, part=1, token=None, slot=None, width=0):
    data = bytes(range(64*(part-1), 64*part))
    return dict(session=job['session'], task=job['tasks'][lane], version=version, part=part,
                slot=slot or uuid4().hex, width=width, resource='file',
                operation=token or uuid4().hex, nonce=uuid4().hex, data=data.hex())


def expected_products(data, role, width):
    by_width = {0: '04' * (len(data)//64), 4: bytes(v for j, v in enumerate(data) if j % 16 < 4).hex(),
                16: data.hex()}
    return sorted({by_width[width], by_width[{0: width, 3: 4, 5: 16}[role]]})


def wire(row):
    return json.dumps(row).encode('ascii') + b'\n'


class ProductPeerTests(unittest.TestCase):
    def launch(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.peer = subprocess.Popen(CMD, cwd=temp.name, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(self.close_peer, self.peer)
        self.jobs = [json.loads(self.peer.stdout.readline()) for _ in range(81)]
        self.pin = json.loads(self.peer.stdout.readline())

    @staticmethod
    def close_peer(peer):
        if peer.poll() is None:
            peer.kill()
        peer.wait(timeout=10)
        peer.stdin.close()
        peer.stdout.close()

    def exchange(self, req):
        self.peer.stdin.write(wire(req))
        self.peer.stdin.flush()
        return json.loads(self.peer.stdout.readline())

    def test_complete_run(self):
        self.launch()
        path = self.root / 'truth.jsonl'
        if os.name == 'posix':
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        original = path.read_bytes()
        self.assertEqual(self.pin, {'truth_sha256': sha256(original).hexdigest()})
        truth = [json.loads(line) for line in original.splitlines()]
        self.assertEqual(len(truth), 81)
        ids = [ident for job in self.jobs for ident in (job['session'], *job['tasks'])]
        self.assertEqual(len(set(ids)), 243)
        self.assertTrue(all(UUID(hex=value).version == 4 and UUID(hex=value).hex == value for value in ids))
        self.assertEqual({tuple(row['bits']) for row in truth}, set(product((0, 3, 5), repeat=4)))
        received, expected = [], []
        for i, job in enumerate(self.jobs):
            self.assertEqual(set(job), {'session', 'tasks', 'resource'})
            self.assertEqual(job['resource'], 'file')
            self.assertEqual(truth[i], dict(job, bits=truth[i]['bits']))
            for version in (1, 2):
                tokens = [uuid4().hex, uuid4().hex]
                slots = [uuid4().hex, uuid4().hex]
                for part in (1, 2, 3):
                    for lane in (0, 1):
                        pos = 2*(version-1) + lane
                        role = truth[i]['bits'][pos]
                        width = (0, 4, 16)[(i+pos) % 3]
                        req = packet(job, lane=lane, part=part, version=version, token=tokens[lane],
                                     slot=slots[lane], width=width)
                        answer = self.exchange(req)
                        del req['width']
                        data = bytes.fromhex(req.pop('data'))
                        source = bytes(range(64 * part))
                        self.assertEqual(answer, dict(req, measured_bytes=len(source), sha256=sha256(data).hexdigest(),
                                                       products=expected_products(data, role, width),
                                                       seq=len(received)+1, local_ns=answer['local_ns']))
                        self.assertGreaterEqual(answer['local_ns'], received[-1]['local_ns'] if received else 0)
                        received.append(answer)
                        folder = self.root / 'objects' / req['slot'] / req['operation']
                        self.assertEqual((folder / 'source').read_bytes(), source)
                        products = sorted(p.read_bytes().hex() for p in folder.iterdir() if p.name != 'source')
                        self.assertEqual(products, expected_products(source, role, width))
                        if part == 3:
                            del req['nonce'], req['part']
                            expected.append(dict(req, sha256=sha256(source).hexdigest(), stored_bytes=len(source),
                                                 products=products))
        self.assertFalse((self.root / 'final.jsonl').exists())
        self.assertEqual(self.peer.communicate(timeout=10)[0], b'')
        self.assertEqual(self.peer.returncode, 0)
        self.assertEqual(path.read_bytes(), original)
        for filename, rows in (('journal.jsonl', received), ('final.jsonl', expected)):
            self.assertEqual([json.loads(r) for r in (self.root / filename).read_bytes().splitlines()], rows)

    def test_incomplete_or_invalid_requests(self):
        for fault in ('missing', 'task', 'version', 'part', 'resource', 'nonce', 'operation', 'reused_slot',
                      'new_token', 'future_version', 'data', 'duplicate_field', 'bit', 'bad_slot',
                      'width', 'boolean_width', 'missing_width', 'changed_slot', 'changed_width'):
            with self.subTest(fault=fault):
                self.launch()
                job = self.jobs[0]
                first = packet(job)
                self.exchange(first)
                other = packet(job, lane=1)
                if fault in ('new_token', 'changed_slot', 'changed_width'):
                    other = packet(job, part=2, token=first['operation'], slot=first['slot'])
                    if fault == 'changed_width':
                        other['width'] = 4
                    else:
                        other['slot' if fault == 'changed_slot' else 'operation'] = uuid4().hex
                elif fault == 'bad_slot':
                    other['slot'] = 'invalid'
                elif fault == 'reused_slot':
                    other['slot'] = first['slot']
                elif fault == 'future_version':
                    other['version'] = 2
                elif fault == 'task':
                    other['task'] = self.jobs[1]['tasks'][0]
                elif fault in ('part', 'version'):
                    other[fault] = True
                elif fault == 'resource':
                    other['resource'] = 'directory'
                elif fault in ('nonce', 'operation'):
                    other[fault] = first[fault]
                elif fault == 'bit':
                    other['bit'] = 3
                elif fault == 'data':
                    other['data'] = 'ff' * 64
                elif fault == 'width':
                    other['width'] = 1
                elif fault == 'boolean_width':
                    other['width'] = False
                elif fault == 'missing_width':
                    del other['width']
                message = wire(other) if fault != 'missing' else b''
                if fault == 'duplicate_field':
                    message = message.replace(b'{', b'{"version":1,')
                self.assertEqual(self.peer.communicate(input=message, timeout=10)[0], b'')
                self.assertEqual(self.peer.returncode, 1)
                self.assertFalse((self.root / 'final.jsonl').exists())
                self.assertEqual(len((self.root / 'journal.jsonl').read_bytes().splitlines()), 1)
