import copy
from collections import Counter
import json
import unittest

from audit import BASE, INDEX, archive, reconcile, timing, wire
from observer import fault, observe


class CheckSeries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows,cls.db = archive(BASE/'observed')
        cls.data = json.loads((BASE/'results.json').read_bytes())

    def test_second_archive(self):
        for name in INDEX:
            rows,db = archive(BASE/name)
            for record in rows:
                self.assertEqual(len(reconcile(*record, db)), 2)

    def test_refuse_wrong_clock_or_worker_or_receipt(self):
        for field in ('begin','read','ack','at','decision'):
            args = copy.deepcopy(self.rows[0])
            _,row,ref,ack = args
            if field in ('begin','read'):
                next(iter(ref['workers'].values()))[field] = 0
            elif field=='ack':
                ack['digest'] = 'wrong'
            elif field=='at':
                row['prefix']['entries'][-1]['at'] = row['tick']
            else:
                row['results'] = {}
            with self.assertRaises(ValueError):
                reconcile(*args,self.db)

    def test_reject_modified_effect(self):
        db = self.db.copy()
        db[next(iter(self.rows[0][1]['effects']))] = []
        with self.assertRaisesRegex(ValueError,'database'):
            reconcile(*self.rows[0],db)

    def test_strict_delivery(self):
        _,row,_,_ = self.rows[0]
        tx = next(iter(row['results']))
        t = Counter()
        timing(t,row,tx,dict(start=row['tick'],begin=row['ack']['accepted'],positive=False))
        self.assertEqual((t['in_budget'],t['both']),(1,0))

    def test_replay_does_not_change_prefix(self):
        _,row,_,_ = next(r for r in self.rows if not r[0][3])
        p = row['prefix']
        before = wire(p)
        for code in ('D','R','K','DR','RK','DK','missing_K','missing_use'):
            items = observe(fault(p,code),row['tick'])
            self.assertTrue(all(i['task'] is None and not i['conforms'] for i in items.values()))
        self.assertEqual(wire(p),before)

    def test_wrong_consensus_and_abstention_are_different(self):
        for group in self.data.values():
            paired = group['paired']
            for code in ('D','R','K','DR','RK','DK','missing_K','missing_use'):
                counts = paired[code]['DRK']['all']
                self.assertEqual((counts['unresolved'],counts['early_match'],counts['early_error']),
                                 (320,0,0))
            common = paired['DRK']['DRK']['all']
            self.assertEqual((common['wrong'],common['post_error']),(160,40))
            intact = paired['intact']['DRK']['same_mode']
            self.assertEqual((intact['positive'],intact['early_match'],intact['detected']),(20,20,80))
            for rows in paired.values():
                for groups in rows.values():
                    for c in groups.values():
                        self.assertEqual(c['right']+c['wrong']+c['unresolved'], c['n'])
                        self.assertEqual(c['post_match']+c['post_error']+c['post_ambiguous'], c['n'])
