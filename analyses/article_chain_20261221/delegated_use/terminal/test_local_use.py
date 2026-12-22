"""Falsify the verifier and check that local scope matters independently of the flag."""
import unittest
from copy import deepcopy
from random import Random
import sqlite3
from tempfile import TemporaryDirectory

from audit import HERE, archive, summarize, json
from local import experiment, setup


class TerminalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = archive(HERE/'records')

    def test_exact(self):
        self.assertEqual(summarize(*self.data),json.loads((HERE/'result.json').read_bytes()))

    def test_dropped_or_duplicated_result(self):
        original = self.data[-1]
        for rows in [original[1:],sorted(original+original[:1])]:
            with self.assertRaises(ValueError):
                summarize(*self.data[:-1],rows)

    def test_state_substitution(self):
        args = deepcopy(self.data)
        args[1][0]['reply']['outcomes']['late']['state'][0] = 1
        args[2][0]['reply']['outcomes']['late']['state'][0] = 1
        with self.assertRaises(ValueError):
            summarize(*args)

    def test_false_ordinary_cannot_extend_local_scope(self):
        req = dict(op='test',permission='lookup',actual='retain',selected=True,payload='dummy')
        with TemporaryDirectory() as tmp:
            db, view = [sqlite3.connect(tmp+'/copy.db') for _ in range(2)]
            try:
                setup(db)
                r = experiment(db,view,req,Random(9))
                for result in r['outcomes'].values():
                    self.assertIn('cached',result['seen'])
                    self.assertNotIn('local',result['seen'])
            finally:
                view.close()
                db.close()
