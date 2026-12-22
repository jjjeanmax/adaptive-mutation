"""Local readback and transaction tests for the standalone synthetic usage sink."""
from contextlib import closing
import json
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4


SCRIPT = Path(__file__).resolve().with_name('eve_usage_store.py')
CMD = [sys.executable, '-I', '-B', '-u', str(SCRIPT)]


def uid():
    return uuid4().hex


def packet(job, part, index):
    start = (part - 1) * 64
    fields = [bytes(range(start + i, start + i + 4)).hex() for i in (0, 60, 16, 12)]
    first, second = sorted([uid(), uid()], reverse=True)
    records = [dict(slot=first, draft=fields[0], applied=fields[2]),
               dict(slot=second, draft=fields[1], applied=fields[1])]
    if index == 0:
        records[1].update(draft=fields[0], applied=fields[2])
    if index == 1:
        records[1].update(applied=fields[3])
    return dict(job, part=part, records=records, nonce=uid())


def fixture():
    for _ in range(81):
        session, tasks = uid(), [uid(), uid()]
        for version in (1, 2):
            jobs = [dict(session=session, task=t, version=version, operation=uid()) for t in tasks]
            for part in (1, 2, 3):
                for i, job in enumerate(jobs):
                    yield packet(job, part, (part + i) % 3)


def wire(req):
    return json.dumps(req).encode('ascii') + b'\n'


class UsageStoreTests(unittest.TestCase):
    def test_interleaving_and_duplicate_values(self):
        requests = list(fixture())
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = subprocess.run(CMD, cwd=tmp, input=b''.join(map(wire, requests)),
                                 capture_output=True, timeout=60)
            self.assertEqual((run.returncode, run.stderr), (0, b''))
            self.assertEqual(run.stdout, (root / 'journal.jsonl').read_bytes())
            final = (root / 'final.jsonl').read_bytes().splitlines()
            self.assertEqual(len(final), 972)
            previous = 0
            expected = []
            for seq, (req, raw, disk) in enumerate(zip(requests, run.stdout.splitlines(), final, strict=True), 1):
                row = json.loads(raw)
                self.assertGreaterEqual(row['local_ns'], previous)
                previous = row['local_ns']
                self.assertEqual(row, dict(req, seq=seq, local_ns=previous))
                self.assertEqual(json.loads(disk), {k: v for k, v in req.items() if k != 'nonce'})
                for item in req['records']:
                    expected.append((seq, item['slot'], bytes.fromhex(item['draft']), bytes.fromhex(item['applied'])))
            with closing(sqlite3.connect(root / 'usage.sqlite3')) as db:
                rows = db.execute('SELECT seq,slot,draft,applied FROM records ORDER BY seq,position')
                self.assertEqual(rows.fetchall(), expected)

    def test_commit_and_update_visible_from_separate_connection(self):
        module = runpy.run_path(str(SCRIPT))
        packet1, packet2 = (next(iter(fixture())) for _ in range(2))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'usage.sqlite3'
            with closing(sqlite3.connect(path)) as writer, closing(sqlite3.connect(path)) as reader:
                writer.execute(module['SCHEMA'])
                writer.execute('CREATE TABLE changes (before BLOB, after BLOB)')
                writer.execute('CREATE TRIGGER edits AFTER UPDATE ON records BEGIN '
                               'INSERT INTO changes VALUES (old.applied,new.applied); END')
                module['save'](writer, 1, packet1)
                changes = [(bytes.fromhex(r['draft']), bytes.fromhex(r['applied'])) for r in packet1['records']]
                self.assertEqual(reader.execute('SELECT * FROM changes').fetchall(), changes)
                self.assertEqual(module['snapshot'](reader, 1)['records'], packet1['records'])
                packet2['records'][1]['slot'] = packet1['records'][0]['slot']
                with self.assertRaises(sqlite3.IntegrityError):
                    module['save'](writer, 2, packet2)
                self.assertEqual(reader.execute('SELECT count(*) FROM records').fetchone(), (2,))

    def test_reject_incomplete_reused_or_malformed(self):
        messages = iter(fixture())
        one, other, two = next(messages), next(messages), next(messages)
        a, b = one['records']
        bad = [
            ([], dict(one, records=[])), ([], dict(one, records=[a, a])),
            ([], dict(one, records=[a, b, b])), ([], dict(one, part=True)),
            ([], dict(one, records=[a, dict(b, extra=0)])),
            ([], dict(one, records=[a, dict(b, slot='../')])),
            ([], dict(one, records=[a, dict(b, draft='04050607')])),
            ([], dict(one, records=[a, dict(b, applied='40414243')])),
            ([], dict(one, version=2)), ([], two),
            ([one], dict(other, records=[a, other['records'][1]])),
            ([one], dict(two, operation=uid())), ([one], dict(two, nonce=one['nonce'])),
            ([one], None)]
        for i, (prefix, malformed) in enumerate(bad):
            with self.subTest(case=i), TemporaryDirectory() as tmp:
                raw = b''.join(map(wire, prefix)) + (wire(malformed) if malformed else b'')
                run = subprocess.run(CMD, cwd=tmp, input=raw, capture_output=True, timeout=10)
                self.assertEqual((run.returncode, run.stderr), (1, b''))
                self.assertEqual(len(run.stdout.splitlines()), len(prefix))
                self.assertFalse((Path(tmp) / 'final.jsonl').exists())

    def test_altered_database_before_eof_is_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with subprocess.Popen(CMD, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer:
                try:
                    for req in fixture():
                        peer.stdin.write(wire(req))
                        peer.stdin.flush()
                        self.assertTrue(peer.stdout.readline())
                    with closing(sqlite3.connect(root / 'usage.sqlite3')) as db:
                        db.execute('UPDATE records SET applied=draft WHERE seq=1 AND position=0')
                        db.commit()
                    peer.communicate(timeout=10)
                    self.assertEqual(peer.returncode, 1)
                    self.assertFalse((root / 'final.jsonl').exists())
                finally:
                    if peer.poll() is None:
                        peer.kill()
