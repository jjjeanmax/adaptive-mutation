from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4

from command.effects import Sink, verify


class EffectsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'effects.sqlite'
        self.sink = Sink(self.path)
        self.addCleanup(self.sink.close)
        self.who = {k: uuid4().hex for k in ('session', 'task', 'operation')}
        self.box = uuid4().hex
        self.slots = sorted([uuid4().hex, uuid4().hex], reverse=True)
        self.actual = [uuid4().hex]
        self.digest = 'af' * 32
        self.frame = dict(identity=self.who, answer=['q0', 'q5'], tick=51)
        self.entry = self.who, self.box, self.slots, self.frame, self.digest, self.actual

    def test_persistent_distinct_effects_in_same_task_and_box(self):
        second = dict(self.who, operation=uuid4().hex)
        other = (second, self.box, self.actual, dict(self.frame, identity=second),
                 self.digest, self.slots)
        for who, box, slots, frame, digest, actual in (self.entry, other):
            self.assertEqual(self.sink.open_job(who, box, slots), dict(box=box, slots=sorted(slots)))
            payload = (json.dumps(frame, sort_keys=True, separators=(',', ':')) + '\n').encode()
            self.assertEqual(self.sink.seal(who, frame), dict(sha=sha256(payload).hexdigest()))
            self.assertEqual(self.sink.commit(who, digest, actual), dict(count=len(actual)))
        self.sink.close()
        before = self.path.read_bytes()
        self.assertTrue(verify(self.path, [other, self.entry]))
        self.assertRaises(ValueError, verify, self.path, [self.entry])
        self.assertEqual(before, self.path.read_bytes())

    def test_binding_and_order(self):
        who, box, slots, frame, digest, actual = self.entry
        stranger = dict(who, task=uuid4().hex)
        self.assertRaises(ValueError, self.sink.seal, who, frame)
        self.sink.open_job(who, box, slots)
        self.assertRaises(ValueError, self.sink.open_job, who, box, slots)
        self.assertRaises(ValueError, self.sink.commit, who, digest, actual)
        self.assertRaises(ValueError, self.sink.seal, who, dict(frame, identity=stranger))
        self.assertRaises(ValueError, self.sink.seal, stranger, dict(frame, identity=stranger))
        self.sink.seal(who, frame)
        self.assertRaises(ValueError, self.sink.seal, who, frame)
        self.assertRaises(ValueError, self.sink.commit, stranger, digest, actual)
        self.assertRaises(ValueError, self.sink.commit, who, digest.upper(), actual)
        self.sink.commit(who, digest, actual)
        self.assertRaises(ValueError, self.sink.commit, who, digest, slots)
        self.assertTrue(verify(self.path, [self.entry]))

    def test_malformed_and_corrupt_records(self):
        who, box, slots, frame, digest, actual = self.entry
        for bad in ([], slots + actual, actual * 2, ['0'*32], ['x']):
            self.assertRaises(ValueError, self.sink.open_job, who, box, bad)
        self.sink.open_job(who, box, slots)
        self.sink.seal(who, frame)
        self.assertRaises(ValueError, verify, self.path, [self.entry])
        self.sink.commit(who, digest, actual)
        self.sink.close()
        for i, bad in enumerate((dict(who, task=uuid4().hex), uuid4().hex, actual,
                                 dict(frame, tick=52), '0'*64, slots)):
            row = list(self.entry)
            row[i] = bad
            self.assertRaises(ValueError, verify, self.path, [row])
        db = sqlite3.connect(self.path)
        try:
            with db:
                db.execute('UPDATE deliveries SET digest=?', ('0'*64,))
        finally:
            db.close()
        self.assertRaises(ValueError, verify, self.path, [self.entry])
