from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import unittest

from audit import archive, verify, BASE, INDEX, change, counts
from contrasts import compare, transitions


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pairs,*cls.tables = archive(BASE/'observed')

    def test_primary_totals(self):
        for root in INDEX:
            pairs,*tables = archive(BASE/root)
            seen = set()
            rows = [v for pair in pairs for v in verify(*pair,*tables,seen)]
            self.assertEqual(counts(rows),(4320,2520,720,1080))
            self.assertEqual(counts(rows,'plain'),(4320,2040,600,1680))
            self.assertEqual(counts(rows,'no_context'),(4320,0,0,4320))
            self.assertEqual(counts(rows,'no_case'),(4320,120,1200,3000))
            self.assertEqual(change(rows),dict(pairs=2160,changes=1800,both=900,
                                               updated=1050,reused=60,stable=210))
            with redirect_stdout(StringIO()):
                groups = compare(rows)
                transitions(rows)
            self.assertEqual(len(groups),10)
            self.assertTrue(all(sorted(c.values())==[24,120] for c in groups.values()))

    def rejects(self,edit):
        data = deepcopy(next(p for p in self.pairs if p[0][-1]=='correct'))
        edit(data[1][1],data[2]['jobs'][1],data[3][1])
        with self.assertRaises(ValueError):
            list(verify(*data,*self.tables,set()))

    def test_unrelated_task(self):
        self.rejects(lambda l,j,r:l['info']['rows'][0]['order']['scope'].__setitem__(2,'another'))

    def test_wrong_recipient(self):
        self.rejects(lambda l,j,r:l['info']['rows'][0].update(target='different'))

    def test_late_answer(self):
        self.rejects(lambda l,j,r:r[0].update(checked=r[0]['written']+1))

    def test_receiver_changes_prediction(self):
        self.rejects(lambda l,j,r:r[0]['answers'].update(bound=[]))

    def test_route_changed_after_collection(self):
        self.rejects(lambda l,j,r:j[0].update(channel_seen='unregistered'))
