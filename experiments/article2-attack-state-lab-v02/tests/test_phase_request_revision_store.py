"""249Б. Журнал, полномочия и фактические записи с двух соединений SQLite."""
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import unittest

from phase_request_revision_store import (FAILED, GAP, SCHEMA, UNKNOWN,
                                          Key, Store)


FIRST = Key(10, 1, 21, 31, 3)
SECOND = Key(10, 2, 22, 32, 3)
VALUES = (44, 5, 6, 1)
MASKS = ((2, 63), (9, 8))


class Clock:
    def __init__(self):
        self.cursor = 100
        self.script = []

    def __call__(self):
        if self.script:
            self.cursor = self.script.pop(0)
        else:
            self.cursor += 1
        return self.cursor


class TwoConnections(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / 'local.sqlite'
        self.db = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(self.db.close)
        self.writer = sqlite3.connect(path, isolation_level=None, timeout=0)
        self.addCleanup(self.writer.close)
        self.writer.executescript(SCHEMA)
        self.writer.executemany('INSERT INTO assignment VALUES(?,?,?,?,?)',
                                [(i, *VALUES) for i in range(1, 5)])
        self.clock = Clock()
        self.store = Store(self.db, clock=self.clock)

    def fresh(self, key, masks=MASKS[0], remaining=GAP):
        ticket = self.store.begin(key, remaining)
        self.assertIsNotNone(ticket)
        self.assertTrue(self.store.issue(ticket, key, masks))
        return ticket

    def both(self):
        return [self.fresh(k, masks) for k, masks in zip((FIRST, SECOND), MASKS)]

    def rows(self):
        return self.writer.execute('SELECT * FROM accounted ORDER BY task,request').fetchall()

    def changes(self):
        return self.writer.execute('SELECT seq,item FROM changes ORDER BY seq').fetchall()

    def edit(self, item, plan):
        self.writer.execute('UPDATE assignment SET plan=? WHERE id=?', (plan,item))

    def test_exact_record_once_and_no_rebinding(self):
        one,two = self.both()
        self.assertFalse(self.store.issue(one,FIRST,MASKS[1]))
        self.assertEqual(self.store.consume(one,SECOND),FAILED)
        self.assertEqual(self.store.consume(replace(one),FIRST),FAILED)
        self.assertEqual(self.store.consume(two,SECOND).pair,MASKS[1])
        a = self.store.consume(one,FIRST)
        self.assertTrue(a.current and a.same and a.global_same and a.stored)
        self.assertEqual(a.pair,MASKS[0])
        self.assertEqual(self.store.consume(one,FIRST),FAILED)
        self.assertIsNone(self.store.begin(FIRST._replace(shared=4)))
        self.assertEqual(self.rows(),[(*FIRST,*MASKS[0]),(*SECOND,*MASKS[1])])
        self.assertEqual(len(self.changes()),4)

    def test_other_instance_and_repeated_primary_key(self):
        self.fresh(SECOND,MASKS[1])
        t = self.fresh(FIRST)
        other = Store(self.writer,clock=self.clock)
        self.assertEqual(other.consume(t,FIRST),FAILED)
        self.assertTrue(self.store.consume(t,FIRST).stored)
        # Даже при новом экземпляре владельца учёт необратимо однократный.
        key = FIRST._replace(shared=4)
        ticket = other.begin(key)
        if ticket is not None:
            self.assertTrue(other.issue(ticket,key,MASKS[1]))
            self.assertEqual(other.consume(ticket,key),FAILED)
        self.assertEqual(self.rows(),[(*FIRST,*MASKS[0])])
        self.assertFalse(self.writer.in_transaction)

    def test_change_then_restore_only_invalidates_first(self):
        a,b = self.both()
        self.writer.execute('BEGIN IMMEDIATE')
        self.edit(1,8)
        self.edit(1,5)
        self.writer.commit()
        self.assertEqual(self.changes()[-2:],[(5,1),(6,1)])
        old = self.store.consume(a,FIRST)
        live = self.store.consume(b,SECOND)
        self.assertTrue(old.same and old.stored and not old.global_same and not old.current)
        self.assertEqual(old.pair,UNKNOWN)
        self.assertTrue(live.same and live.stored and live.current and not live.global_same)
        self.assertEqual(self.rows(),[(*FIRST,*UNKNOWN),(*SECOND,*MASKS[1])])

    def test_delete_insert_second_same_app_version(self):
        a,b = self.both()
        self.writer.execute('DELETE FROM assignment WHERE id=2')
        self.writer.execute('INSERT INTO assignment VALUES(2,?,?,?,?)',VALUES)
        self.assertEqual(self.changes()[-2:],[(5,2),(6,2)])
        old = self.store.consume(b,SECOND)
        self.assertTrue(old.same and old.stored and not old.current)
        self.assertTrue(self.store.consume(a,FIRST).current)
        self.assertEqual(self.rows(),[(*FIRST,*MASKS[0]),(*SECOND,*UNKNOWN)])

    def test_shared_replace_invalidates_both(self):
        a,b = self.both()
        self.edit(3,8)
        self.edit(3,5)
        self.assertEqual(self.changes()[-2:],[(5,3),(6,3)])
        for k,t in ((SECOND,b),(FIRST,a)):
            value = self.store.consume(t,k)
            self.assertTrue(value.stored and value.same)
            self.assertFalse(value.global_same or value.current)
        self.assertEqual(self.rows(),[(*FIRST,*UNKNOWN),(*SECOND,*UNKNOWN)])

    def test_inactive_and_missing_do_not_resurrect(self):
        a,b = self.both()
        self.writer.execute('UPDATE assignment SET active=0 WHERE id=1')
        self.writer.execute('DELETE FROM assignment WHERE id=2')
        self.assertIsNone(self.store.begin(FIRST._replace(request=50)))
        self.assertIsNone(self.store.begin(SECOND._replace(request=51)))
        for key,t in ((FIRST,a),(SECOND,b)):
            result=self.store.consume(t,key)
            self.assertTrue(result.stored)
            self.assertFalse(result.current or result.same)
            self.assertEqual(result.pair,UNKNOWN)

    def test_update_id_tracks_old_and_new(self):
        a,b = self.both()
        self.writer.execute('UPDATE assignment SET id=5 WHERE id=1')
        self.writer.execute('UPDATE assignment SET id=1 WHERE id=5')
        self.assertEqual(self.changes()[-4:],[(5,1),(6,5),(7,5),(8,1)])
        self.assertTrue(self.store.consume(b,SECOND).current)
        old=self.store.consume(a,FIRST)
        self.assertTrue(old.same and not old.current)

    def test_noop_update_is_new_record(self):
        t = self.fresh(FIRST)
        self.edit(1,5)
        result = self.store.consume(t,FIRST)
        self.assertTrue(result.same and result.stored)
        self.assertFalse(result.current)
        self.assertEqual(self.changes()[-1],(5,1))

    def test_rollback_local_changes(self):
        a,b = self.both()
        before = self.changes()
        self.writer.execute('BEGIN IMMEDIATE')
        self.edit(1,8)
        self.edit(3,9)
        self.assertEqual(len(self.changes()),6)
        self.writer.rollback()
        self.assertEqual(self.changes(),before)
        for t in (b,a):
            r=self.store.consume(t,t.key)
            self.assertTrue(r.same and r.global_same and r.current and r.stored)
        self.assertEqual(self.rows(),[(*FIRST,*MASKS[0]),(*SECOND,*MASKS[1])])

    def test_other_row_and_partial_rollback(self):
        a,b = self.both()
        self.writer.execute('BEGIN IMMEDIATE')
        self.edit(4,8)
        self.writer.execute('SAVEPOINT staged')
        self.edit(1,7)
        self.edit(3,6)
        self.writer.execute('ROLLBACK TO staged')
        self.writer.execute('RELEASE staged')
        self.writer.commit()
        self.assertEqual(self.changes()[-1],(5,4))
        for t in (a,b):
            r=self.store.consume(t,t.key)
            self.assertTrue(r.current and r.same and r.stored)
            self.assertFalse(r.global_same)

    def test_writer_busy_cannot_delay_or_retry(self):
        a,b = self.both()
        self.assertEqual(self.db.execute('PRAGMA busy_timeout').fetchone(),(0,))
        self.writer.execute('BEGIN IMMEDIATE')
        self.edit(4,7)
        self.assertEqual(self.store.consume(a,FIRST),FAILED)
        self.assertFalse(self.db.in_transaction)
        self.assertTrue(self.writer.in_transaction)
        self.writer.rollback()
        self.assertEqual(self.store.consume(a,FIRST),FAILED)
        self.assertTrue(self.store.consume(b,SECOND).stored)
        self.assertEqual(self.rows(),[(*SECOND,*MASKS[1])])

    def test_reader_prevents_commit_rollback_entire_record(self):
        self.writer.execute('PRAGMA journal_mode=DELETE')
        a = self.fresh(FIRST)
        self.writer.execute('BEGIN')
        self.assertEqual(len(self.changes()),4)
        self.assertEqual(self.store.consume(a,FIRST),FAILED)
        self.assertFalse(self.db.in_transaction)
        self.writer.rollback()
        self.assertEqual(self.rows(),[])
        self.assertEqual(self.store.consume(a,FIRST),FAILED)

    def test_issue_at_start_or_end(self):
        for k,d in ((FIRST,0),(SECOND,10)):
            ticket=self.store.begin(k,remaining=10)
            self.clock.script=[ticket.start+d]
            self.assertFalse(self.store.issue(ticket,k,MASKS[0]))
            self.assertFalse(self.store.issue(ticket,k,MASKS[0]))
            self.assertEqual(self.store.consume(ticket,k),FAILED)
        self.assertEqual(self.rows(),[])

    def test_rollback_if_clock_reaches_limit_before_commit(self):
        for i,scenario in enumerate(([1,2,3],[2,1,3],[2,10,11],[2,3,10],[2,4,3])):
            self.store=Store(self.db,clock=self.clock)
            key=FIRST._replace(request=100+i)
            ticket=self.fresh(key,remaining=10)
            self.clock.script=[ticket.start+x for x in scenario]
            self.assertEqual(self.store.consume(ticket,key),FAILED)
            self.clock.script=[]
            self.assertFalse(self.db.in_transaction)
            self.assertEqual(self.rows(),[])

    def test_invalid_clock_permanently_stops_each_stage(self):
        expected=[]
        for i in range(6):
            for j,bad in enumerate((90 if i else -1,True,1.5,2**63)):
                with self.subTest(stage=i,bad=bad):
                    clock=Clock()
                    clock.script=list(range(100,107))
                    clock.script[i]=bad
                    store=Store(self.db,clock=clock)
                    key=FIRST._replace(request=200+i*4+j)
                    ticket=store.begin(key)
                    self.assertEqual(ticket is None,i==0)
                    self.assertEqual(store.issue(ticket,key,MASKS[0]),i>=2)
                    reply=store.consume(ticket,key)
                    if i==5:
                        self.assertTrue(reply.current and reply.stored)
                        self.assertEqual(reply.done,-1)
                        expected.append((*key,*MASKS[0]))
                    else:
                        self.assertEqual(reply,FAILED)
                    self.assertFalse(self.db.in_transaction)
                    self.assertEqual(self.rows(),expected)
                    self.assertIsNone(store.begin(SECOND))

    def test_late_commit_retains_counter_but_is_not_timely(self):
        ticket=self.fresh(FIRST,remaining=10)
        self.clock.script=[ticket.start+x for x in (2,3,4,10)]
        r=self.store.consume(ticket,FIRST)
        self.assertTrue(r.stored and r.current)
        self.assertLess(r.used,ticket.until)
        self.assertEqual(r.done,ticket.until)
        self.assertEqual(self.rows(),[(*FIRST,*MASKS[0])])

    def test_wrong_assignment_or_pair(self):
        for key in (tuple(FIRST),FIRST._replace(session=True),FIRST._replace(request=0),
                    FIRST._replace(attempt=2**63),FIRST._replace(shared=FIRST.task)):
            self.assertIsNone(self.store.begin(key))
        for lifetime in (True,0,GAP+1):
            self.assertIsNone(self.store.begin(FIRST,lifetime))
        t=self.store.begin(FIRST)
        for value in (None,[2,4],(1,),(1,True),(1,0),(1,64)):
            self.assertFalse(self.store.issue(t,FIRST,value))
        self.assertFalse(self.store.issue(replace(t),FIRST,MASKS[0]))
        self.assertFalse(self.store.issue(t,SECOND,MASKS[0]))
        self.assertEqual(self.rows(),[])

    def test_requires_idle_private_connection(self):
        with closing(sqlite3.connect(':memory:')) as legacy:
            with self.assertRaises(ValueError):
                Store(legacy)
        self.db.execute('BEGIN')
        with self.assertRaises(ValueError):
            Store(self.db)
        self.assertIsNone(self.store.begin(FIRST))
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()

    def test_replacement_before_issue_is_detected_before_use(self):
        t=self.store.begin(FIRST)
        self.edit(1,12)
        self.assertTrue(self.store.issue(t,FIRST,MASKS[0]))
        outcome=self.store.consume(t,FIRST)
        self.assertTrue(outcome.stored)
        self.assertFalse(outcome.same or outcome.current)
        self.assertEqual(self.rows(),[(*FIRST,*UNKNOWN)])


if __name__=='__main__':
    unittest.main()
