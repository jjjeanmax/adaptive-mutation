"""Local subprocess and read-only database tests of the store-side audit."""
from contextlib import closing, contextmanager
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from . import eve_store_audit as audit
from .test_eve_follow_peer import packet, send


HERE = Path(__file__).resolve().parent


@contextmanager
def worker(root, mode):
    cmd = [sys.executable, '-I', '-B', '-u', 'eve_store_audit.py', mode]
    with subprocess.Popen(cmd, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()


class StoreAuditTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for script in ('eve_store_audit.py', 'eve_follow_peer.py'):
            shutil.copyfile(HERE / script, self.root / script)

    def test_separate_process_and_full_journal(self):
        with worker(self.root, 'consumer') as consumer:
            jobs = [json.loads(consumer.stdout.readline()) for _ in range(256)]
            self.assertEqual(set(json.loads(consumer.stdout.readline())), {'truth_sha256'})
            with worker(self.root, 'audit') as verifier:
                self.assertNotEqual(verifier.pid, consumer.pid)
                lines, previous = [], -1
                for job in jobs:
                    for version in (1, 2):
                        operations = [uuid4().hex for _ in (0, 1)]
                        for part in (1, 2, 3):
                            for lane in (0, 1):
                                page = packet(job, lane, version, operations[lane], part)
                                send(consumer, page)
                                primary = json.loads(consumer.stdout.readline())
                                req = {k: page[k] for k in audit.IDENTITY}
                                req['nonce'] = uuid4().hex
                                send(verifier, req)
                                lines.append(verifier.stdout.readline())
                                row = json.loads(lines[-1])
                                stamp = row['local_ns']
                                self.assertGreater(stamp, previous)
                                previous = stamp
                                self.assertEqual(row, dict(req, seq=len(lines), local_ns=stamp,
                                    input_digest=primary['query_digest'] or primary['stored_digest'],
                                    found_ids=primary['matches'], write_id=primary['object_id']))
                self.assertEqual(verifier.communicate(timeout=10), (b'', b''))
                self.assertEqual(verifier.returncode, 0)
                self.assertEqual((self.root / 'audit.jsonl').read_bytes(), b''.join(lines))
            self.assertEqual(consumer.communicate(timeout=10), (b'', b''))
            self.assertEqual(consumer.returncode, 0)
        self.assertFalse(any(self.root.glob('synthetic-follow-*')))
        final = (self.root / 'final.jsonl').read_bytes().splitlines()
        self.assertEqual(len(lines), len(final))
        for actual, expected in zip(lines, final):
            row, saved = json.loads(actual), json.loads(expected)
            self.assertTrue(all(row[k] == saved[k] for k in (*audit.IDENTITY, 'seq')))
            operand = bytes.fromhex(saved['query_key'] or saved['stored_bytes'])
            self.assertEqual(row['input_digest'], sha256(operand).hexdigest())
            self.assertEqual((row['found_ids'], row['write_id']), (saved['matches'], saved['object_id']))

    def test_missing_ambiguous_mismatched_and_uncommitted_outcomes(self):
        path = self.root / 'store.db'
        peer = runpy.run_path(str(HERE / 'eve_follow_peer.py'))
        req = dict(session=uuid4().hex, task=uuid4().hex, operation=uuid4().hex, version=1, part=1)
        page = bytes(range(64))
        with closing(sqlite3.connect(str(path))) as writer:
            writer.execute('PRAGMA journal_mode=WAL')
            writer.executescript(peer['SCHEMA'])
            peer['publish'](writer, 1, req, page)
            with closing(audit.read_only(path)) as db:
                with self.assertRaises(sqlite3.OperationalError):
                    db.execute('DELETE FROM pages')
                oid = uuid4().hex
                writer.execute('INSERT INTO objects VALUES (1,?,?)', (oid, page[12:16]))
                with self.assertRaises(ValueError):
                    audit.observe(db, 1, req)
                writer.commit()
                self.assertEqual(audit.observe(db, 1, req)['write_id'], oid)
                for update in (dict(task=uuid4().hex), dict(version=2), dict(operation=uuid4().hex),
                               dict(part=2), dict(version=True), dict(role='q0')):
                    with self.assertRaises(ValueError):
                        audit.observe(db, 1, dict(req, **update))
                hit = uuid4().hex
                with writer:
                    writer.execute('UPDATE objects SET body=?', (page[:4],))
                with self.assertRaises(ValueError):
                    audit.observe(db, 1, req)
                with writer:
                    writer.execute('UPDATE objects SET body=?', (page[12:16],))
                    writer.execute('INSERT INTO directory VALUES (?,?)', (page[:4], hit))
                    writer.execute('INSERT INTO searches VALUES (1,?,?)', (page[:4], hit))
                with self.assertRaises(ValueError):
                    audit.observe(db, 1, req)
                with writer:
                    writer.execute('DELETE FROM objects')
                self.assertEqual(audit.observe(db, 1, req)['found_ids'], [hit])
                with writer:
                    writer.execute('UPDATE searches SET hit=?', (uuid4().hex,))
                with self.assertRaises(ValueError):
                    audit.observe(db, 1, req)

    def test_reject_copied_outcome_and_replayed_nonce(self):
        # A store-only fixture has no role file, consumer output or public roster.
        folder = self.root / 'synthetic-follow-test'
        folder.mkdir()
        peer = runpy.run_path(str(HERE / 'eve_follow_peer.py'))
        req = dict(session=uuid4().hex, task=uuid4().hex, operation=uuid4().hex,
                   version=1, part=1, nonce=uuid4().hex)
        with closing(sqlite3.connect(str(folder / 'follow.sqlite3'))) as db:
            db.executescript(peer['SCHEMA'])
            for i in (1, 2):
                peer['publish'](db, i, dict(req, part=i), bytes(range(64)))
                peer['consume'](db, i, 5, set())
        for change in (dict(role=3), dict(matches=['hit']), dict(part=2), None):
            with worker(self.root, 'audit') as reader:
                if change is not None:
                    send(reader, dict(req, **change))
                else:
                    send(reader, req)
                    self.assertTrue(reader.stdout.readline())
                    send(reader, dict(req, part=2))
                self.assertEqual(reader.communicate(timeout=10), (b'', b''))
                self.assertEqual(reader.returncode, 1)
            (self.root / 'audit.jsonl').unlink()
