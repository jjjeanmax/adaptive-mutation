import itertools
import sqlite3
import unittest
from contextlib import closing

from phase_priority452 import project, issue, OLD, FRESH, UNKNOWN
from phase_recipient452 import NORMAL, OBJECT, probe


class PriorityTests(unittest.TestCase):
    def test_compare_to_simulator(self):
        for a,b,v in itertools.product((0,2),(0,2),range(4)):
            def report(x):
                return x if (a,b)[x%2]<1 else v
            self.assertEqual(project((a,b)),probe(report,parity_contract=True))

    def test_indeterminate(self):
        for bad in (1, 0.0, False, None, 4):
            self.assertEqual(project((0,bad)),UNKNOWN)
        self.assertEqual(project(None),UNKNOWN)

    def test_version_change(self):
        with closing(sqlite3.connect(':memory:')) as db:
            db.execute("create table earlier(a,b,epoch)")
            db.execute("create table stock(even_priority,odd_priority,epoch)")
            def run(view, available=True, exclusive=True):
                return issue(db, OBJECT, view, available=available, exclusive=exclusive)
            with self.assertRaises(ValueError):
                run('live')
            db.execute("begin immediate")
            db.execute("insert into earlier values(2,2,1)")
            db.execute("insert into stock values(0,0,2)")
            self.assertEqual(run('old'),(OLD,NORMAL))
            self.assertEqual(run('checked'),(UNKNOWN,NORMAL|OBJECT))
            self.assertEqual(run('live'),(FRESH,OBJECT))
            self.assertEqual(run('live',False),(UNKNOWN,NORMAL|OBJECT))
            self.assertEqual(run('live',True,False),(FRESH,NORMAL|OBJECT))
            db.execute("insert into stock values(2,2,1)")
            with self.assertRaises(ValueError):
                run('live')
