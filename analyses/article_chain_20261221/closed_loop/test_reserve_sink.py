from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from reservation.sink import Sink


class TestReserve(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'receiver.sqlite'
        self.s = Sink(self.path)
        self.who = {name: uuid4().hex for name in ('session', 'task', 'operation')}
        self.box = uuid4().hex
        self.assertEqual(self.s.reserve(self.who, self.box), dict(box=self.box, count=0))

    def row(self, i, part, status=200):
        def digest(name, n):
            return sha256(f"{self.who['operation']}/{name}/{n}".encode()).hexdigest()
        work = dict(status=200, value=digest('work', i), elapsed=4, total=6)
        task = dict(status=status)
        if isinstance(status, int):
            task.update(part=part, elapsed=4, value=digest('task', part) if status == 200 else None)
        return dict(work=work, task=task, slot=i)

    def test_complete(self):
        for slot in range(1, 5):
            row = self.row(slot, slot, 200 if slot <= 3 else 'done')
            data = (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode()
            self.assertEqual(self.s.put(self.who, self.box, row),
                             dict(box=self.box, count=min(slot, 3), complete=slot >= 3, slot=slot,
                                  work_ok=True, payload_sha=sha256(data).hexdigest()))
        with self.assertRaises(ValueError):
            self.s.put(self.who, self.box, self.row(5, 1, 'done'))
        self.s.close()
        db = sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True)
        self.addCleanup(db.close)
        self.assertEqual(db.execute('SELECT count(*), count(fragment) FROM receipts').fetchone(), (4, 3))

    def test_binding_and_retry(self):
        self.addCleanup(self.s.close)
        with self.assertRaises(ValueError):
            self.s.reserve(self.who, uuid4().hex)
        with self.assertRaises(ValueError):
            self.s.put(dict(self.who, task=uuid4().hex), self.box, self.row(1, 1))
        bad = self.row(1, 1)
        bad['task']['value'] = 'wrong'
        for row in (bad, self.row(2, 1), self.row(1, 2), self.row(1, 1, 'done')):
            with self.assertRaises(ValueError):
                self.s.put(self.who, self.box, row)
        for i, status, count in [(1, 410, 0), (2, 'renewed', 0), (3, 200, 1), (4, 200, 2)]:
            row = self.row(i, max(1, count), status)
            if i == 1:
                row['work'].update(status=410, value=None)
            ans = self.s.put(self.who, self.box, row)
            self.assertEqual((ans['count'], ans['work_ok']), (count, i != 1))

    def test_bad_write_rolls_back(self):
        self.addCleanup(self.s.close)
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        with db:
            db.execute("""CREATE TRIGGER broken AFTER INSERT ON receipts
                          BEGIN UPDATE receipts SET fragment=NULL; END""")
        with self.assertRaises(ValueError):
            self.s.put(self.who, self.box, self.row(1, 1))
        self.assertEqual(db.execute('SELECT count(*) FROM receipts').fetchone(), (0,))

    def test_mutation(self):
        self.s.put(self.who, self.box, self.row(1, 1))
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        with db:
            db.execute("UPDATE receipts SET fragment='changed'")
        with self.assertRaises(ValueError):
            self.s.put(self.who, self.box, self.row(2, 2))
        self.assertEqual(db.execute('SELECT count(*) FROM receipts').fetchone(), (1,))
        with self.assertRaises(ValueError):
            self.s.close()
