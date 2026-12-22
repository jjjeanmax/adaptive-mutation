"""Synthetic edge cases and an optional independent in-memory SQL cross-check."""
import csv
import io
import json
import os
import sqlite3
import unittest

if __package__:
    from . import ledger
else:
    import ledger


def row(action, time, user='user', target='target'):
    return [action + '_access', target, user, '2010-01-01 00:00:00', '2010-01-01 ' + time]


def counts(*rows):
    return ledger.summarize(iter([ledger.HEADER, *rows]))


class PermissionLedgerTests(unittest.TestCase):
    def test_exact_key_order_and_second_ties(self):
        add, remove = row('add', '00:00:01'), row('remove', '00:00:02')
        result = counts(remove, add, remove, row('remove', '00:00:02', user='other'),
                        row('remove', '00:00:02', target='other'), row('add', '00:00:03'))
        self.assertEqual(result['quality']['extra_rows_in_unanimous_blocks'], 1)
        self.assertEqual(result['quality']['single_block_pairs'], 2)
        cell = result['eligible']
        self.assertEqual(cell['pairs_with_change'], 1)
        self.assertEqual(cell['missed_revocations'], 1)
        self.assertEqual(cell['missed_grants'], 1)
        self.assertEqual(result['clean'], cell)
        self.assertNotIn('target', json.dumps(result))
        self.assertNotIn('user', json.dumps(result))

    def test_contradictory_second_is_not_bridged(self):
        cell = counts(row('add', '00:00:00'), row('remove', '00:00:01'), row('add', '00:00:01'),
                      row('remove', '00:00:02'), row('add', '00:01:01'))
        self.assertEqual(cell['quality']['boundaries_touching_ambiguity'], 2)
        self.assertEqual(cell['eligible']['boundaries'], 1)
        self.assertEqual(cell['eligible']['delays_seconds']['60']['unknown'], 1)
        self.assertEqual(cell['clean']['pairs'], 0)

    def test_lag_boundary_includes_equal_and_can_skip_many_updates(self):
        cell = counts(row('add', '00:00:00'), row('remove', '00:00:58'),
                      row('add', '00:01:00'))['eligible']['delays_seconds']
        self.assertEqual(cell['1'], dict(stale_grant=1, stale_revocation=1, same=0, unknown=0))
        self.assertEqual(cell['60'], dict(stale_grant=0, stale_revocation=0, same=1, unknown=1))
        self.assertEqual(cell['86400']['unknown'], 2)

    def test_invalid_calendar_and_request_direction(self):
        for value in ('50000', '0000-00-00 00:00:00', '2010-01-01', '2010-01-01 00:00:00+00:00'):
            self.assertIsNone(ledger.second(value))
        corrupt = row('add', '00:00:03')
        corrupt[-1] = '50000'
        early = row('remove', '00:00:02')
        early[-2] = '2010-01-01 00:00:03'
        data = counts(row('add', '00:00:01'), early, corrupt, row('add', '00:00:00', user=''))
        self.assertEqual(data['quality']['excluded_rows'], 2)
        self.assertEqual(data['quality']['request_after_authorization'], 1)
        self.assertEqual(data['eligible']['boundaries'], 1)
        self.assertEqual(data['clean']['pairs'], 0)
        with self.assertRaises(ValueError):
            counts(row('unknown', '00:00:00'))

    def test_stored_denominators(self):
        data = json.loads(ledger.EXPECTED.read_text(encoding='utf-8'))
        q = data['quality']
        self.assertEqual(q['rows'], q['add_access'] + q['remove_access'])
        self.assertEqual(q['blocks'] - q['pairs'] - q['boundaries_touching_ambiguity'],
                         data['eligible']['boundaries'])
        for key in ('clean', 'eligible'):
            cell = data[key]
            self.assertEqual(cell['same'] + cell['missed_revocations'] + cell['missed_grants'],
                             cell['boundaries'])
            for comparison in cell['delays_seconds'].values():
                self.assertEqual(sum(comparison.values()), cell['boundaries'])

    @unittest.skipUnless(os.getenv('UCI216_ZIP'), 'set UCI216_ZIP to verify the source in memory')
    def test_archive_independent_sql(self):
        raw = ledger.history(os.environ['UCI216_ZIP'])
        expected = json.loads(ledger.EXPECTED.read_text(encoding='utf-8'))['eligible']
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('CREATE TABLE raw(action TEXT,target TEXT,actor TEXT,req TEXT,auth TEXT)')
        with io.TextIOWrapper(io.BytesIO(raw), encoding='utf-8-sig', newline='') as source:
            rows = csv.reader(source)
            self.assertEqual(next(rows), ledger.HEADER)
            db.executemany('INSERT INTO raw VALUES(?,?,?,?,?)', rows)
        # SQLite also parses short numbers as Julian dates. Require the documented width.
        anomalies = db.execute("""SELECT SUM(length(auth)=5), SUM(auth='0000-00-00 00:00:00'),
                               SUM(actor='' OR target='') FROM raw""").fetchone()
        self.assertEqual(anomalies, (403, 9, 0))
        db.execute("""CREATE TABLE blocks AS SELECT target,actor,auth,MAX(action) state,
                   COUNT(DISTINCT action) kinds FROM raw WHERE length(auth)=19 AND datetime(auth) IS NOT NULL
                   GROUP BY target,actor,auth""")
        self.assertEqual(db.execute('SELECT MAX(kinds) FROM blocks').fetchone(), (1,))
        db.execute('CREATE UNIQUE INDEX prefix ON blocks(target,actor,auth)')
        db.execute("""CREATE TABLE differences AS SELECT target,actor,auth,state,
                   lag(state) OVER(PARTITION BY target,actor ORDER BY auth) previous FROM blocks""")
        pairs = db.execute("""SELECT COUNT(*),SUM(changed) FROM (SELECT MAX(state!=previous) changed
                           FROM differences WHERE previous IS NOT NULL GROUP BY target,actor)""").fetchone()
        self.assertEqual(pairs, (expected['pairs'], expected['pairs_with_change']))
        for delay, cell in expected['delays_seconds'].items():
            result = db.execute("""WITH c AS MATERIALIZED (SELECT d.state,
                (SELECT state FROM blocks WHERE target=d.target AND actor=d.actor AND auth<=datetime(d.auth,?)
                 ORDER BY auth DESC LIMIT 1) prior FROM differences d WHERE previous IS NOT NULL)
                SELECT SUM(state=prior),SUM(state='remove_access' AND prior='add_access'),
                SUM(state='add_access' AND prior='remove_access'),SUM(prior IS NULL) FROM c""",
                                (f'-{delay} seconds',)).fetchone()
            self.assertEqual(result, (cell['same'], cell['stale_grant'], cell['stale_revocation'], cell['unknown']))


if __name__ == '__main__':
    unittest.main()
