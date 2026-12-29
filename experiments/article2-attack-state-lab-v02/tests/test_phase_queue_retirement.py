import sqlite3
import unittest

from phase_queue_retirement import Snapshot, observe, retirement
from phase_task_last_writer import Generation, Receiver, Signal


class RetirementTests(unittest.TestCase):
    task = Generation(1, 0, 3)

    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE generations(session, line, version, sealed);
            CREATE TABLE items(session, line, version, state);
            INSERT INTO generations VALUES(1,0,3,1), (1,0,2,1);
            INSERT INTO items VALUES(1,0,2,'acknowledged');
        """)

    def sample(self):
        return retirement(observe(self.db, self.task, clock=lambda: 7), complete=True)

    def test_old_empty_open_and_closed(self):
        self.assertIsNone(self.sample())
        self.db.execute("INSERT INTO items VALUES(1,0,3,'acknowledged')")
        self.assertEqual(self.sample(), Signal(self.task, 7))
        self.db.execute("UPDATE generations SET sealed=0")
        self.assertIsNone(self.sample())
        self.db.execute("UPDATE generations SET sealed=1")
        self.db.execute("INSERT INTO generations VALUES(1,0,3,1)")
        self.assertIsNone(self.sample())

    def test_any_unsettled_part_prevents_retirement(self):
        self.db.execute("INSERT INTO items VALUES(1,0,3,'acknowledged')")
        self.db.execute("INSERT INTO items VALUES(1,0,3,NULL)")
        for state in (None, 'running', 'scheduled', 'retry', 'unconfirmed', 'other'):
            self.db.execute("UPDATE items SET state=? WHERE rowid=3", (state,))
            self.assertIsNone(self.sample())

    def test_snapshot_is_committed(self):
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO items VALUES(1,0,3,'acknowledged')")
        self.assertIsNone(self.sample())
        self.db.rollback()
        self.assertIsNone(self.sample())
        self.db.execute("INSERT INTO items VALUES(1,0,3,'acknowledged')")
        self.db.execute("PRAGMA read_uncommitted=1")
        self.assertIsNone(self.sample())
        self.db.close()
        self.assertIsNone(self.sample())

    def test_uncertain_contract_or_corrupt_snapshot(self):
        s = Snapshot(self.task, 7, 1, 1, 1)
        for bad in (False, None, 1):
            self.assertIsNone(retirement(s, complete=bad))
        for bad in (None, s._replace(total=True), s._replace(acknowledged=-1),
                    s._replace(sealed=2), s._replace(observed=-1),
                    s._replace(task=Generation(1, 0, False))):
            self.assertIsNone(retirement(bad, complete=True))

    def test_no_replay_into_new_generation(self):
        receiver = Receiver(clock=iter(range(6, 20)).__next__)
        receiver.install(self.task, assured=True)
        signal = retirement(Snapshot(self.task, 7, 1, 1, 1), complete=True)
        self.assertEqual(receiver.receive(signal).state, 'withdrawn')
        new = Generation(1, 0, 4)
        receiver.install(new, assured=True)
        self.assertEqual(receiver.receive(signal).state, 'foreign_or_closed')
        self.assertTrue(receiver.retained(new))


if __name__ == '__main__':
    unittest.main()
