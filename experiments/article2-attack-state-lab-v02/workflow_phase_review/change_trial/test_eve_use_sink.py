"""Local subprocess tests of the independent fixture sink and partial outcomes."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4


CMD = [sys.executable, '-I', '-B', '-u', str(Path(__file__).resolve().with_name('eve_use_sink.py'))]


def uid():
    return uuid4().hex


def identity():
    return dict(session=uid(), task=uid(), version=1, operation=uid(), slot=uid(), resource='file')


def data(part, width):
    source = bytes(range(192))[64*(part-1):64*part]
    return bytes(x for i, x in enumerate(source) if i % 16 < width)


def packet(job, part, recipients):
    return dict(job, part=part, nonce=uid(), products=[[r, data(part, w).hex()] for r, w in recipients])


def wire(row):
    return json.dumps(row).encode('ascii') + b'\n'


class SinkTests(unittest.TestCase):
    def test_interleaving_and_partial_outcomes(self):
        x, y = sorted([uid(), uid()])
        first = identity()
        jobs = [first, dict(identity(), session=first['session']),
                dict(identity(), session=first['session'], task=first['task'], version=2)]
        recipients = [[(y, 4), (x, 16)], [(y, 16), (x, 4)], [(x, 16)]]
        messages, outputs = [], {}
        for indices in ((0, 1), (2,)):
            for part in (1, 2, 3):
                for j in indices:
                    job = jobs[j]
                    targets = list(reversed(recipients[j])) if part == 2 else recipients[j]
                    if part == 3:
                        targets = targets[:j]
                    messages.append(packet(job, part, targets))
                    for target, width in targets:
                        outputs[j, target] = outputs.get((j, target), b'') + data(part, width)
        with TemporaryDirectory() as temp:
            root = Path(temp)
            run = subprocess.run(CMD, cwd=temp, input=b''.join(map(wire, messages)), capture_output=True, timeout=10)
            self.assertEqual((run.returncode, run.stderr), (0, b''))
            self.assertEqual(run.stdout, (root / 'journal.jsonl').read_bytes())
            previous = 0
            for seq, (req, raw) in enumerate(zip(messages, run.stdout.splitlines(), strict=True), 1):
                row = json.loads(raw)
                self.assertGreaterEqual(row['local_ns'], previous)
                previous = row['local_ns']
                self.assertEqual(row, dict(req, seq=seq, local_ns=previous))
            final = [json.loads(row) for row in (root / 'final.jsonl').read_bytes().splitlines()]
            self.assertEqual(len(final), len(jobs))
            for j, job in enumerate(jobs):
                products = sorted([r, outputs[j, r].hex()] for r, _ in recipients[j])
                self.assertEqual(final[j], dict(job, products=products))
                for r, _ in recipients[j]:
                    path = root / 'objects' / job['slot'] / job['operation'] / r
                    self.assertEqual(path.read_bytes(), outputs[j, r])

    def test_final_only_destination_and_changed_width(self):
        x, y, z = uid(), uid(), uid()
        job = identity()
        messages = [packet(job, p, [(x, 16), (y, 4)]) for p in (1, 2)]
        messages.append(packet(job, 3, [(z, 4), (y, 16)]))
        with TemporaryDirectory() as temp:
            run = subprocess.run(CMD, cwd=temp, input=b''.join(map(wire, messages)), capture_output=True, timeout=10)
            self.assertEqual((run.returncode, run.stderr), (0, b''))
            expected = {x: data(1, 16) + data(2, 16), y: data(1, 4) + data(2, 4) + data(3, 16), z: data(3, 4)}
            row = json.loads((Path(temp) / 'final.jsonl').read_bytes())
            self.assertEqual(row, dict(job, products=sorted([k, v.hex()] for k, v in expected.items())))
            self.assertEqual(json.loads(run.stdout.splitlines()[-1])['products'], messages[-1]['products'])
            for dest, stored in expected.items():
                self.assertEqual((Path(temp) / 'objects' / job['slot'] / job['operation'] / dest).read_bytes(), stored)

    def test_corruption_after_receipt_fails_final_verification(self):
        job = identity()
        dest = uid()
        with TemporaryDirectory() as temp:
            root = Path(temp)
            with subprocess.Popen(CMD, cwd=temp, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer:
                try:
                    for part in (1, 2, 3):
                        peer.stdin.write(wire(packet(job, part, [(dest, 4)])))
                        peer.stdin.flush()
                        self.assertEqual(json.loads(peer.stdout.readline())['seq'], part)
                    path = root / 'objects' / job['slot'] / job['operation'] / dest
                    path.write_bytes(b'changed')
                    peer.communicate(timeout=10)
                    self.assertEqual(peer.returncode, 1)
                    self.assertFalse((root / 'final.jsonl').exists())
                finally:
                    if peer.poll() is None:
                        peer.kill()

    def test_invalid_messages(self):
        job = identity()
        x, y, z = uid(), uid(), uid()
        one, two, three = [packet(job, i, [(x, 16), (y, 4)]) for i in (1, 2, 3)]
        head, middle = wire(one), wire(two)
        trials = [(head, b''), (b'', middle), (head, head), (head, head.replace(one['nonce'].encode(), uid().encode())),
                  (b'', wire(dict(one, version=True))), (b'', wire(dict(one, part=True))),
                  (b'', wire(dict(one, slot='../folder'))), (b'', wire(dict(one, products=[]))),
                  (b'', wire(packet(job, 1, [(x, 16), (x, 4)]))),
                  (b'', wire(packet(job, 1, [(x, 4), (y, 4), (z, 4)]))),
                  (b'', wire(dict(one, products=[[x, data(2, 16).hex()]]))),
                  (b'', wire(dict(one, products=[[x, '04']]))),
                  (b'', head.replace(b'{', b'{"version":1,')), (b'', head.rstrip()),
                  (head, wire(dict(two, nonce=one['nonce']))), (head, wire(packet(job, 2, [(x, 16)]))),
                  (head, wire(packet(job, 2, [(x, 16), (z, 4)]))),
                  (head, wire(packet(job, 2, [(x, 4), (y, 16)]))),
                  (head+middle, wire(packet(job, 3, [(z, 16), (z, 4)]))),
                  (head+middle, wire(packet(job, 3, [(y, 16), (x, 4), (z, 16)]))),
                  (head+middle+wire(three), wire(packet(job, 3, [])))]
        for field in ('slot', 'operation', 'session', 'task', 'version', 'resource'):
            value = {'version': 2, 'resource': 'directory'}.get(field, uid())
            trials.append((head, wire(dict(two, **{field: value}))))
        for field in ('slot', 'operation'):
            other = dict(identity(), **{field: job[field]})
            trials.append((head, wire(packet(other, 1, [(x, 16)]))))
        for i, (prefix, bad) in enumerate(trials):
            with self.subTest(case=i), TemporaryDirectory() as temp:
                run = subprocess.run(CMD, cwd=temp, input=prefix+bad, capture_output=True, timeout=10)
                self.assertEqual((run.returncode, run.stderr), (1, b''))
                self.assertEqual(len(run.stdout.splitlines()), len(prefix.splitlines()))
                self.assertFalse((Path(temp) / 'final.jsonl').exists())
