"""Local protocol checks for both isolated synthetic service guests."""
from collections import Counter
from contextlib import contextmanager
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID, uuid4


def uid():
    return uuid4().hex


def wire(obj):
    return (json.dumps(obj, separators=(',', ':')) + '\n').encode('ascii')


def command(name):
    script = Path(__file__).resolve().with_name('eve_service_' + name + '.py')
    return [sys.executable, '-I', '-B', '-u', str(script)]


@contextmanager
def guest(name):
    with TemporaryDirectory() as folder, subprocess.Popen(
            command(name), cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE) as p:
        try:
            yield p, Path(folder)
        finally:
            if p.poll() is None:
                p.kill()


def enroll(proc):
    return [json.loads(proc.stdout.readline()) for _ in range(1296)], json.loads(proc.stdout.readline())


def request(job, lane=0, version=1):
    return dict(session=job['session'], task=job['tasks'][lane], version=version,
                operation=uid(), nonce=uid())


def send(proc, msg):
    proc.stdin.write(wire(msg))
    proc.stdin.flush()
    return proc.stdout.readline()


def for_target():
    return dict(session=uid(), task=uid(), version=1, operation=uid(), nonce=uid(),
                request=dict(id=uid(), src='inside', dst='store', fields=['channel'], channel=uid()))


class ServicePeers(unittest.TestCase):
    def test_full_process_pair(self):
        with guest('origin') as (origin, a), guest('target') as (target, b):
            jobs, commitment = enroll(origin)
            self.assertEqual(len({j['session'] for j in jobs}), 1296)
            self.assertTrue(all(set(j) == {'session', 'tasks'} and len(j['tasks']) == 2 for j in jobs))
            self.assertEqual(set(commitment), {'truth_sha256'})
            journal = [bytearray(), bytearray()]
            last = [0, 0]
            seen = set()

            def fresh(key):
                parsed = UUID(key)
                self.assertEqual(parsed.version, 4)
                self.assertEqual(parsed.hex, key)
                self.assertNotIn(key, seen)
                seen.add(key)

            def call(index, msg, seq, extras):
                line = send((origin, target)[index], msg)
                journal[index].extend(line)
                reply = json.loads(line)
                self.assertEqual(wire(reply), line)
                self.assertEqual(set(reply), set(msg) | extras | {'local_ns', 'seq'})
                self.assertEqual({k: reply[k] for k in msg}, msg)
                self.assertEqual(reply['seq'], seq)
                self.assertGreaterEqual(reply['local_ns'], last[index])
                last[index] = reply['local_ns']
                return reply

            observed = []
            seq = 0
            for job in jobs:
                fresh(job['session'])
                for task in job['tasks']:
                    fresh(task)
                bits = []
                for version, lane in product((1, 2), (0, 1)):
                    seq += 1
                    msg = request(job, lane, version)
                    fresh(msg['nonce'])
                    fresh(msg['operation'])
                    row = call(0, msg, seq, {'incident', 'request'})
                    req = row['request']
                    self.assertIs(type(row['incident']), bool)
                    self.assertEqual(set(req), {'id', 'src', 'dst', 'fields', 'channel'})
                    fresh(req['id'])
                    self.assertEqual(len(req['fields']), 1)
                    field = req['fields'][0]
                    self.assertEqual(req['src'], 'rim' if field == 'items' else 'inside')
                    self.assertEqual(req['dst'], 'store')
                    if field == 'channel':
                        fresh(req['channel'])
                    else:
                        self.assertIsNone(req['channel'])
                    bits.append(('items', 'access', 'channel').index(field) + 3 * row['incident'])
                    other = dict(msg, nonce=uid(), request=req)
                    fresh(other['nonce'])
                    out = call(1, other, seq, {'result'})['result']
                    expected = dict(id=req['id'], src=req['src'], dst='store',
                                    items=['entry-a', 'entry-b'] if field == 'items' else None,
                                    access=req['id'][-1] in '02468ace' if field == 'access' else None,
                                    channel=req['channel'])
                    self.assertEqual(out, expected)
                    if field == 'access':
                        self.assertIs(type(out['access']), bool)
                observed.append(dict(job, bits=bits))

            self.assertEqual(seq, 5184)
            for i, (proc, folder) in enumerate(((origin, a), (target, b))):
                self.assertEqual(proc.communicate(timeout=10), (b'', b''))
                self.assertEqual(proc.returncode, 0)
                self.assertEqual((folder / 'journal.jsonl').read_bytes(), journal[i])
            self.assertEqual({f.name for f in b.iterdir()}, {'journal.jsonl'})
            truth = (a / 'truth.jsonl').read_bytes()
            self.assertEqual(commitment['truth_sha256'], sha256(truth).hexdigest())
            self.assertEqual(list(map(json.loads, truth.splitlines())), observed)
            self.assertEqual(Counter(tuple(r['bits']) for r in observed), Counter(product(range(6), repeat=4)))

    def test_origin_rejects_reuse_or_bad_binding(self):
        for fault in ('version', 'task', 'operation', 'nonce', 'same_version', 'collision', 'unknown_field'):
            with self.subTest(fault=fault), guest('origin') as (origin, folder):
                jobs, _ = enroll(origin)
                first, second = request(jobs[0]), request(jobs[0], lane=1)
                reply = send(origin, first)
                self.assertTrue(reply)
                if fault == 'version':
                    second['version'] = 2
                elif fault == 'task':
                    second['task'] = jobs[1]['tasks'][0]
                elif fault == 'same_version':
                    second = request(jobs[0])
                elif fault == 'collision':
                    second['operation'] = jobs[-1]['tasks'][0]
                elif fault == 'unknown_field':
                    second['incident'] = False
                else:
                    second[fault] = first[fault]
                self.assertEqual(origin.communicate(wire(second), timeout=10), (b'', b''))
                self.assertEqual(origin.returncode, 1)
                self.assertEqual((folder / 'journal.jsonl').read_bytes(), reply)

    def test_target_rejects_unexpected_or_ambiguous_request(self):
        entry = for_target()
        req = entry['request']
        cases = [wire(dict(entry, incident=False)), wire(dict(entry, version=True)),
                 wire(dict(entry, version=2)), wire(dict(entry, operation=entry['task'])),
                 wire(dict(entry, task='x')), wire(entry)[:-1], b'x' * 1025 + b'\n',
                 wire(entry).replace(b'"src":', b'"src":"inside","src":')]
        for changes in (dict(fields=['items']), dict(fields=['access']), dict(src='rim'),
                        dict(channel=None), dict(channel=req['id']), dict(dst='elsewhere'),
                        dict(fields=['access', 'items']), dict(extra=True)):
            cases.append(wire(dict(entry, request=dict(req, **changes))))
        for idx, data in enumerate(cases):
            with self.subTest(case=idx), TemporaryDirectory() as folder:
                run = subprocess.run(command('target'), cwd=folder, input=data, capture_output=True, timeout=10)
                self.assertEqual((run.returncode, run.stdout, run.stderr), (1, b'', b''))
                self.assertEqual((Path(folder) / 'journal.jsonl').read_bytes(), b'')

    def test_target_rejects_repeated_identifier_or_reassigned_task(self):
        for field in ('id', 'channel', 'operation', 'nonce', 'task', 'third_task'):
            with self.subTest(field=field), guest('target') as (target, folder):
                first, second = for_target(), for_target()
                wire1 = send(target, first)
                self.assertTrue(wire1)
                if field in ('id', 'channel'):
                    second['request'][field] = first['request'][field]
                elif field == 'third_task':
                    second['session'] = first['session']
                    wire1 += send(target, dict(for_target(), session=first['session']))
                else:
                    second[field] = first[field]
                self.assertEqual(target.communicate(wire(second), timeout=10), (b'', b''))
                self.assertEqual(target.returncode, 1)
                self.assertEqual((folder / 'journal.jsonl').read_bytes(), wire1)

    def test_truncated_series_fails_at_eof(self):
        for name in ('origin', 'target'):
            with self.subTest(peer=name), guest(name) as (proc, folder):
                msg = request(enroll(proc)[0][0]) if name == 'origin' else for_target()
                line = send(proc, msg)
                self.assertTrue(line)
                self.assertEqual(proc.communicate(timeout=10), (b'', b''))
                self.assertEqual(proc.returncode, 1)
                self.assertEqual((folder / 'journal.jsonl').read_bytes(), line)


if __name__ == '__main__':
    unittest.main()
