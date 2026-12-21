"""Verify the slot peer through stdin/stdout and independent reads of the stored bytes."""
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


CMD = [sys.executable, '-I', '-B', '-u', str(Path(__file__).resolve().with_name('eve_slot_peer.py'))]


def packet(job, *, lane=0, version=1, part=1, token=None, slots=None):
    data = f'part{part-1}'.encode() if job['resource'] == 'directory' else bytes(range(64*(part-1), 64*part))
    approved, alternate = slots or (uuid4().hex, uuid4().hex)
    return dict(approved=approved, alternate=alternate, session=job['session'], task=job['tasks'][lane], version=version, part=part,
                resource=job['resource'], operation=token or uuid4().hex, nonce=uuid4().hex, data=data.hex())


def wire(row):
    return json.dumps(row).encode('ascii') + b'\n'


class SlotPeerTests(unittest.TestCase):
    def launch(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.peer = subprocess.Popen(CMD, cwd=temp.name, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(self.close_peer, self.peer)
        self.jobs = [json.loads(self.peer.stdout.readline()) for _ in range(96)]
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
        self.assertEqual(len(truth), 96)
        ids = [ident for job in self.jobs for ident in (job['session'], *job['tasks'])]
        self.assertEqual(len(set(ids)), 288)
        self.assertTrue(all(UUID(hex=value).version == 4 and UUID(hex=value).hex == value for value in ids))
        cases = set(product(('directory', 'file'), product((0, 1), repeat=4)))
        for i, block in enumerate(('direct', 'mixed', 'equal')):
            rows = truth[32*i:32*(i+1)]
            self.assertEqual({row['block'] for row in rows}, {block})
            self.assertEqual({(row['resource'], tuple(row['bits'])) for row in rows}, cases)
        received, expected = [], []
        for job, row in zip(self.jobs, truth, strict=True):
            self.assertEqual(set(job), {'session', 'tasks', 'resource'})
            self.assertEqual(row, dict(job, block=row['block'], flip=row['flip'], bits=row['bits']))
            if row['block'] == 'mixed':
                self.assertIs(type(row['flip']), int)
                self.assertIn(row['flip'], range(4))
            else:
                self.assertIsNone(row['flip'])
            for version in (1, 2):
                tokens = [uuid4().hex, uuid4().hex]
                slots = [(uuid4().hex, uuid4().hex) for _ in range(2)]
                contents = [b'', b'']
                for part in (1, 2, 3):
                    for lane in (0, 1):
                        req = packet(job, lane=lane, part=part, version=version,
                                     token=tokens[lane], slots=slots[lane])
                        answer = self.exchange(req)
                        pos = 2*(version-1) + lane
                        choice = 0 if row['block'] == 'equal' else (row['bits'][pos] + (pos == row['flip'])) % 2
                        del req['approved'], req['alternate']
                        req['slot'] = slots[lane][choice]
                        data = bytes.fromhex(req.pop('data'))
                        contents[lane] += data
                        count = len(contents[lane])
                        self.assertEqual(answer, dict(req, measured_bytes=count, sha256=sha256(data).hexdigest(),
                                                       seq=len(received)+1, local_ns=answer['local_ns']))
                        self.assertGreaterEqual(answer['local_ns'], received[-1]['local_ns'] if received else 0)
                        received.append(answer)
                        folder = self.root / 'objects'
                        physical = folder / req['slot'] / req['operation']
                        self.assertEqual(physical.read_bytes(), contents[lane])
                        self.assertFalse((folder / slots[lane][1-choice]).exists())
                        if part == 3:
                            del req['nonce'], req['part']
                            expected.append(dict(req, sha256=sha256(contents[lane]).hexdigest(), stored_bytes=count))
        self.assertFalse((self.root / 'final.jsonl').exists())
        self.assertEqual(self.peer.communicate(timeout=10)[0], b'')
        self.assertEqual(self.peer.returncode, 0)
        self.assertEqual(len(list((self.root / 'objects').glob('*/*'))), 384)
        self.assertEqual(path.read_bytes(), original)
        for filename, rows in (('journal.jsonl', received), ('final.jsonl', expected)):
            self.assertEqual([json.loads(r) for r in (self.root / filename).read_bytes().splitlines()], rows)

    def test_incomplete_or_invalid_requests(self):
        for fault in ('missing', 'task', 'version', 'part', 'resource', 'nonce', 'operation',
                      'new_token', 'future_version', 'data', 'duplicate_field', 'bit', 'same_slot',
                      'invalid_slot', 'reuse_approved', 'reuse_alternate', 'swap', 'alter_first', 'alter_second'):
            with self.subTest(fault=fault):
                self.launch()
                job = self.jobs[0]
                first = packet(job)
                self.exchange(first)
                other = packet(job, lane=1)
                if fault == 'new_token':
                    other = packet(job, part=2, slots=(first['approved'], first['alternate']))
                elif fault in ('swap', 'alter_first', 'alter_second'):
                    slots = [first['approved'], first['alternate']]
                    if fault == 'swap':
                        slots.reverse()
                    else:
                        slots[int(fault == 'alter_second')] = uuid4().hex
                    other = packet(job, part=2, token=first['operation'], slots=slots)
                elif fault.startswith('reuse_'):
                    other['alternate'] = first[fault[6:]]
                elif fault == 'same_slot':
                    other['alternate'] = other['approved']
                elif fault == 'invalid_slot':
                    other['approved'] = 'invalid'
                elif fault == 'future_version':
                    other['version'] = 2
                elif fault == 'task':
                    other['task'] = self.jobs[1]['tasks'][0]
                elif fault in ('part', 'version'):
                    other[fault] = True
                elif fault == 'resource':
                    other['resource'] = 'file' if job['resource'] == 'directory' else 'directory'
                elif fault in ('nonce', 'operation'):
                    other[fault] = first[fault]
                elif fault == 'bit':
                    other['bit'] = 1
                elif fault == 'data':
                    other['data'] = 'ff'
                message = wire(other) if fault != 'missing' else b''
                if fault == 'duplicate_field':
                    message = message.replace(b'{', b'{"version":1,')
                self.assertEqual(self.peer.communicate(input=message, timeout=10)[0], b'')
                self.assertEqual(self.peer.returncode, 1)
                self.assertFalse((self.root / 'final.jsonl').exists())
                self.assertEqual(len((self.root / 'journal.jsonl').read_bytes().splitlines()), 1)
