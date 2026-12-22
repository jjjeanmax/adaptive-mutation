"""Software-only checks. Tests cannot access any guest or operate a service."""
from collections import Counter
from contextlib import closing
from itertools import product
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from contrast26 import audit, layout, run
import audit_reservation
from reservation import monitor


class Design(TestCase):
    def test_isolated_schedule(self):
        rows = list(layout.schedule(503))
        self.assertEqual(len(rows), 960)
        self.assertEqual(rows, list(layout.schedule(503)))
        self.assertNotEqual(rows, list(layout.schedule(504)))
        keys = Counter()
        seeds = {}
        for ref in rows:
            job = ref['job']
            key = (job['kind'], job['history'], job['keep'], ref['case'], ref['extra'])
            keys[key + (ref['policy'],)] += 1
            self.assertEqual(seeds.setdefault(key, ref['seed']), ref['seed'])
            self.assertTrue(job['proactive'])
        self.assertEqual(keys, Counter(product(layout.KINDS, ('es','se'), 'es', layout.CASES,
                                               (True, False), layout.ARMS)))
        self.assertEqual(run.original.N, 800)
        self.assertEqual(audit_reservation.N, 800)
        self.assertEqual(run.collect.__globals__['N'], 960)
        self.assertIs(run.original.collect.__globals__['estimate'], monitor.estimate)
        self.assertIs(audit_reservation.reconcile.__globals__['m'], monitor)

    def test_unresolved_not_success(self):
        self.assertEqual(audit.favorable(1, 1), 1)
        self.assertIsNone(audit.favorable(1, None))
        self.assertIsNone(audit.favorable(None, 1))
        self.assertEqual(audit.favorable(None, 0), 0)
        self.assertEqual(audit.favorable(0, None), 0)
        result = audit.comparison(dict(enough=1, incomplete=None), dict(enough=0, incomplete=0))
        self.assertEqual(result['only_first'], 1)
        self.assertEqual(result['unknown'], 1)
        self.assertEqual(audit.timing([audit.LIMIT-1, audit.LIMIT])['under_250ms'], 1)


class Archive(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = audit.load(audit.PIN, audit.INDEX)
        cls.db = sqlite3.connect(':memory:')
        with closing(sqlite3.connect((audit.OBS/'recipient.sqlite').as_uri()+'?mode=ro', uri=True)) as src:
            src.backup(cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def test_independent_comparators(self):
        seen = Counter()
        with patch.object(monitor, 'estimate', side_effect=AssertionError), \
                patch.object(monitor, 'classify', side_effect=AssertionError), \
                patch.object(monitor, 'action', side_effect=AssertionError):
            for i, frame in enumerate(self.data['issued'][::2]):
                window = run.view(*self.data['calls'][i*14:i*14+3])
                policy, _, records = window
                if policy == 'phase':
                    continue
                seen[policy] += 1
                self.assertEqual(set(records[0]['reply']['answer']), {'grant'})
                self.assertFalse(any('inputs' in item for item in records))
                who = frame['identity']
                self.assertEqual(run.estimate(who, window, frame['tick']), frame['answer'])
                at_boundary = run.estimate(who, window, records[-1]['arrived'])
                self.assertFalse(at_boundary['valid'])
                self.assertEqual(at_boundary['selected'], 'a0')
        self.assertEqual(seen, {'static': 320, 'observable': 320})

    def test_recipient_mutation(self):
        try:
            self.db.execute("UPDATE receipts SET payload=x'01' WHERE rowid=1")
            with self.assertRaises(ValueError):
                audit.reconcile(self.data, self.db)
        finally:
            self.db.rollback()

    def test_sealed_proposal_and_clock(self):
        first = self.data['issued'][0]
        for edit in ({'issued': 0}, {'answer': dict(first['answer'], selected='bad')}):
            issued = [dict(first, **edit), *self.data['issued'][1:]]
            with self.assertRaises(ValueError):
                audit.reconcile(dict(self.data, issued=issued), self.db)

    def test_score_denominators(self):
        rows = audit.reconcile(self.data, self.db)
        result = audit.score(rows)
        self.assertEqual(result['blocks'], 160)
        for arm in layout.ARMS:
            self.assertEqual(result['policies'][arm]['n'], 320)
            self.assertEqual(result['policies'][arm]['service_requests'], 1280)
        for c in result['paired'].values():
            self.assertEqual(sum(c[key] for key in ('both', 'neither', 'only_first',
                                                   'only_second', 'unknown')), 160)
        self.assertEqual(sum(r['n'] for r in result['by_phase'].values()), 320)
        with self.assertRaises(ValueError):
            audit.score(rows[:-1])
