"""Checks on isolated temporary SQLite files, without an HTTP service."""
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from command.executor import Queue, verify


def uid():
    return uuid4().hex


class CommandExecutorTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'executor.sqlite'
        self.queue = Queue(self.path)
        self.addCleanup(self.queue.close)
        self.who = dict(session=uid(), task=uid(), operation=uid())
        self.ids = [uid(), uid()]
        self.args = (self.who, self.ids, self.ids[0], uid(), 'items')

    def test_selection_and_repeated_task(self):
        entries = []
        for i, kind in enumerate(('items', 'access', 'find', 'channel', 'retain')):
            who = dict(self.who, operation=uid())
            ids = [uid(), uid()]
            chosen = ids[i % 2]
            args = who, ids, chosen, uid(), kind
            answer = self.queue.start(*args)
            self.assertEqual((answer['queue'], answer['parent']), (chosen, chosen))
            self.assertEqual(answer['service']['request']['id'], who['operation'])
            self.assertEqual(answer['service']['request']['fields'],
                             ['content' if kind in ('find', 'retain') else kind])
            self.assertEqual(self.queue.finish(who), dict(done=True))
            entries.append((who, ids[::-1], *args[2:], answer))
        self.assertTrue(verify(self.path, entries))
        with self.assertRaises(ValueError):
            verify(self.path, entries[:-1])
        entries[0][-1]['service']['reply']['items'] = []
        with self.assertRaises(ValueError):
            verify(self.path, entries)

    def test_wrong_binding_and_incomplete(self):
        answer = self.queue.start(*self.args)
        for key in self.who:
            with self.assertRaises(ValueError):
                self.queue.finish(dict(self.who, **{key: uid()}))
        with self.assertRaises(ValueError):
            self.queue.start(dict(self.who, operation=uid()), *self.args[1:])
        entries = [(*self.args, answer)]
        with self.assertRaises(ValueError):
            verify(self.path, entries)
        self.queue.finish(self.who)
        with self.assertRaises(ValueError):
            self.queue.finish(self.who)
        with self.assertRaises(ValueError):
            self.queue.start(*self.args)
        self.assertTrue(verify(self.path, entries))
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        with db:
            db.execute("UPDATE commands SET kind='find' WHERE command=?", (self.ids[1],))
        with self.assertRaises(ValueError):
            verify(self.path, entries)

    def test_reject_and_roll_back(self):
        for i, bad in [(0, dict(self.who, session='bad')), (1, self.ids[:1] * 2),
                       (2, uid()), (3, 'bad'), (4, 'unknown')]:
            args = list(self.args)
            args[i] = bad
            with self.assertRaises(ValueError):
                self.queue.start(*args)
        with patch('fixture.service_record', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.queue.start(*self.args)
        self.assertTrue(verify(self.path, []))
