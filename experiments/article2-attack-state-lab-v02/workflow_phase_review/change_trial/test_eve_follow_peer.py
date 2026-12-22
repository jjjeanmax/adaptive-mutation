"""Local SQLite and JSONL tests of the isolated synthetic follow-up peer."""
from contextlib import closing, contextmanager
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID, uuid4


SCRIPT = Path(__file__).resolve().with_name('eve_follow_peer.py')
CMD = [sys.executable, '-I', '-B', '-u', str(SCRIPT)]


def uid():
    return uuid4().hex


def packet(job, lane, version, operation, part):
    start = (part - 1) * 64
    return dict(session=job['session'], task=job['tasks'][lane], operation=operation,
                part=part, version=version, nonce=uid(), data=bytes(range(start, start+64)).hex())


def send(peer, request):
    peer.stdin.write(json.dumps(request).encode('ascii') + b'\n')
    peer.stdin.flush()


@contextmanager
def process(root):
    with subprocess.Popen(CMD, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as peer:
        try:
            jobs = [json.loads(peer.stdout.readline()) for _ in range(256)]
            seal = json.loads(peer.stdout.readline())
            yield peer, jobs, seal
        finally:
            if peer.poll() is None:
                peer.kill()


class FollowTests(unittest.TestCase):
    def test_interleaving_and_final_export(self):
        with TemporaryDirectory() as tmp, process(tmp) as (peer, jobs, seal):
            root = Path(tmp)
            truth = (root / 'truth.jsonl').read_bytes()
            self.assertEqual(seal, dict(truth_sha256=sha256(truth).hexdigest()))
            plan = [json.loads(line) for line in truth.splitlines()]
            self.assertCountEqual([tuple(r['bits']) for r in plan], list(product((0, 0, 3, 5), repeat=4)))
            expected, responses = [], []
            ids, hits = set(), {}
            for job, actual in zip(jobs, plan, strict=True):
                self.assertEqual(set(job), {'session', 'tasks', 'resource'})
                self.assertEqual(actual, dict(job, bits=actual['bits']))
                for version in (1, 2):
                    operations, actions = [uid(), uid()], {}
                    for part in (1, 2, 3):
                        for lane in (0, 1):
                            seq = len(expected) + 1
                            req = packet(job, lane, version, operations[lane], part)
                            send(peer, req)
                            response = peer.stdout.readline()
                            row = json.loads(response)
                            responses.append(response)
                            data = bytes.fromhex(req.pop('data'))
                            nonce = req.pop('nonce')
                            role = actual['bits'][(version-1)*2 + lane]
                            action = 3 if row['query_digest'] else 5
                            self.assertEqual(action, role or actions.setdefault(lane, action))
                            if action == 3:
                                hit, = row['matches']
                                self.assertEqual(hit, hits.setdefault(part, hit))
                                identifier, body, oid = data[:4], None, None
                            else:
                                identifier, body, oid = None, data[12:16], row['object_id']
                                self.assertNotIn(oid, ids)
                                self.assertEqual(UUID(hex=oid).version, 4)
                                ids.add(oid)
                            matches = [hits[part]] if action == 3 else None
                            q = sha256(identifier).hexdigest() if identifier else None
                            s = sha256(body).hexdigest() if body else None
                            self.assertEqual(row, dict(req, seq=seq, nonce=nonce, local_ns=row['local_ns'],
                                                       query_digest=q, stored_digest=s, matches=matches,
                                                       object_id=oid))
                            expected.append(dict(req, seq=seq, matches=matches, object_id=oid,
                                                 query_key=identifier.hex() if identifier else None,
                                                 stored_bytes=body.hex() if body else None))
            self.assertEqual(peer.communicate(timeout=10), (b'', b''))
            self.assertEqual(peer.returncode, 0)
            self.assertEqual(len(expected), 3072)
            self.assertEqual(len(set(hits.values())), 3)
            self.assertTrue(ids.isdisjoint(hits.values()))
            self.assertEqual((root / 'journal.jsonl').read_bytes(), b''.join(responses))
            actual = [json.loads(r) for r in (root / 'final.jsonl').read_bytes().splitlines()]
            self.assertEqual(actual, expected)

    def test_queries_and_objects_depend_on_the_committed_input(self):
        module = runpy.run_path(str(SCRIPT))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'fixture.sqlite3'
            with closing(sqlite3.connect(path)) as writer, closing(sqlite3.connect(path)) as consumer, \
                    closing(sqlite3.connect(path)) as audit:
                writer.executescript(module['SCHEMA'])
                identity = dict(session=uid(), task=uid(), operation=uid(), version=1, part=1)
                with writer:
                    writer.execute('INSERT INTO directory VALUES (?,?)', (bytes(range(4)), uid()))
                module['publish'](writer, 1, identity, bytes(range(64)))
                module['consume'](consumer, 1, 3, set())
                self.assertEqual(module['snapshot'](audit, 1)['query_key'], '00010203')
                module['publish'](writer, 2, dict(identity, part=2), bytes(range(64, 128)))
                # A missing directory entry cannot be replaced with a fabricated hit.
                with self.assertRaises(ValueError):
                    module['consume'](consumer, 2, 3, set())
                module['consume'](consumer, 2, 5, set())
                self.assertEqual(module['snapshot'](audit, 2)['stored_bytes'], '4c4d4e4f')

    def test_bad_request_or_incomplete_series(self):
        for case in ('extra', 'page', 'nonce', 'operation', 'part', 'foreign', 'incomplete'):
            with self.subTest(case=case), TemporaryDirectory() as tmp, process(tmp) as (peer, jobs, _):
                first = packet(jobs[0], 0, 1, uid(), 1)
                send(peer, first)
                self.assertTrue(peer.stdout.readline())
                second = packet(jobs[0], 0, 1, first['operation'], 2)
                if case != 'incomplete':
                    changes = dict(extra=dict(active=0), page=dict(data=first['data']),
                                   nonce=dict(nonce=first['nonce']), operation=dict(operation=uid()),
                                   part=dict(part=True), foreign=dict(task=uid()))
                    send(peer, dict(second, **changes[case]))
                self.assertEqual(peer.communicate(timeout=10), (b'', b''))
                self.assertEqual(peer.returncode, 1)
                self.assertFalse((Path(tmp) / 'final.jsonl').exists())
