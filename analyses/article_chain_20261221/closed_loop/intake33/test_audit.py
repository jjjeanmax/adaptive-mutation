"""Cross-check full deliveries and show the effect of altered records offline."""
from copy import deepcopy
import unittest

from audit import AGE, BASE, INDEX, PHASES, archive, change, counts, overlap, passes, report, verify


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pairs,*cls.tables = archive(BASE/'observed')

    def test_primary_totals(self):
        for node in INDEX:
            if node=='observed':
                pairs,tables = self.pairs,self.tables
            else:
                pairs,*tables = archive(BASE/node)
            seen = set()
            rows = [v for pair in pairs for v in verify(*pair,*tables,seen)]
            first = node=='observed'
            print(node)
            report(rows)
            self.assertEqual(len(seen),1440*30)
            self.assertEqual(counts(rows),(5760,1789,1067,2904) if first else (5760,1791,1080,2889))
            self.assertEqual(counts(rows,'ledger'),(5760,2880,2880,0) if first else (5760,2873,2879,8))
            for variant in ('open','missing'):
                self.assertEqual(counts(rows,variant),(5760,0,0,5760))
            self.assertEqual(change(rows)['both'],571 if first else 570)
            self.assertEqual(sum(r['elapsed']>=AGE for r in rows),0 if first else 8)
            self.assertEqual(sum(r['write_ns']>=AGE for r in rows),0 if first else 10)
            for k in PHASES:
                group = [r for r in rows if r['role']==k]
                self.assertEqual(len(group),960)
                self.assertFalse(passes(group))
            for selected in (rows,[r for r in rows if r['mode']=='balanced']):
                bound = overlap(selected)
                self.assertEqual(bound['cells'],20)
                self.assertEqual(bound['capacity'][0],0)
                self.assertEqual(6*bound['oracle'],5*len(selected))
                self.assertTrue(all(5*c < 4*n for c,n in zip(bound['capacity'],bound['n'])))
            for r in rows:
                self.assertEqual(r['mechanism'],r['step'])
                if r['elapsed']>=AGE:
                    self.assertTrue(all(v==list(PHASES) for v in r['answers'].values()))
                if len(r['answers']['checked'])==1:
                    self.assertEqual(r['answers']['ledger'],r['answers']['checked'])

    def rejects(self,edit):
        data = deepcopy(self.pairs[0])
        edit(data[1][1]['info']['rows'][0],data[2]['jobs'][1][0],data[3][1][0])
        with self.assertRaises(ValueError):
            list(verify(*data,*self.tables,set()))

    def test_foreign_request(self):
        self.rejects(lambda r,j,a:r['instruction'].update(task_id='foreign'))

    def test_dispatch_boundary(self):
        self.rejects(lambda r,j,a:r.update(at=r['sent']))

    def test_wrong_recipient(self):
        self.rejects(lambda r,j,a:r.update(target='unknown'))

    def test_future_receiver(self):
        self.rejects(lambda r,j,a:r.update(verified=a['written']))

    def test_foreign_packet(self):
        self.rejects(lambda r,j,a:a.update(sha='0'*64))

    def test_actor_changed_prediction(self):
        self.rejects(lambda r,j,a:a['answers'].update(checked=[]))

    def test_late_application(self):
        self.rejects(lambda r,j,a:a.update(applied=a['written']))

    def test_route_changed_after_collection(self):
        self.rejects(lambda r,j,a:j.update(channel_seen='unregistered'))

    def test_cannot_count_archive_twice(self):
        pair = self.pairs[0]
        seen = set()
        list(verify(*pair,*self.tables,seen))
        with self.assertRaisesRegex(ValueError,'reused identifier'):
            list(verify(*pair,*self.tables,seen))
