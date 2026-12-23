"""The original inventory algorithm and data stay available for historical audits."""
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from ledger48 import layout, observer, stock
import inventory53


class WorstCase(Random):
    def randint(self, lo, hi):
        if (lo, hi) in ((25, 45), (1, 10)):
            return lo
        return hi


class Inventory(TestCase):
    def test_domain(self):
        old = invalid = valid_new = 0
        for base, inbound, threshold in product(range(25, 46), range(1, 11), range(8, 25)):
            room = base + inbound - threshold
            valid = []
            for spare in range(5):
                old += 1
                if room - spare < 1:
                    invalid += 1
                else:
                    valid.append(spare)
            upper = inventory53.spare_limit(base, inbound, threshold)
            self.assertEqual(list(range(upper + 1)), valid)
            valid_new += upper + 1
        self.assertEqual((old, invalid, valid_new), (17850, 15, 17835))
        with self.assertRaises(ValueError):
            inventory53.spare_limit(23, 1, 24)

    def test_extreme_debit(self):
        with patch.object(stock, 'SystemRandom', return_value=WorstCase(0)), \
                closing(sqlite3.connect(':memory:')) as db:
            group = next(g for g in stock.create(db, layout) if g['link'] == 'aligned')
            _, spare = group['pairs'][0]
            with self.assertRaises(ValueError):
                observer.shortage(stock.read(db, spare), spare)
        with closing(sqlite3.connect(':memory:')) as db:
            groups = inventory53.create(db, layout, rng=WorstCase(0))
            count, largest = db.execute(
                'SELECT count(*),max(delta) FROM movements WHERE ordinal=2').fetchone()
            self.assertEqual((count, largest), (3200, -1))
            for g in groups:
                for need, spare in g['pairs']:
                    records = inventory53.read(db, spare)
                    if g['link'] == 'missing':
                        self.assertIsNone(records)
                    else:
                        self.assertEqual(observer.shortage(records, spare), need)

    def test_before_allocation(self):
        for name, hidden in [('ledger48', 0), ('disagreement48', 10), ('approval49', 0)]:
            p = Path(__file__).resolve().parent / name / 'observed' / 'initial.sqlite'
            with closing(sqlite3.connect(p.as_uri()+'?mode=ro&immutable=1', uri=True)) as db:
                rows = db.execute('SELECT visible,count(*),sum(delta>=0),sum(delta=0) '
                                  'FROM positions JOIN movements USING(box) '
                                  'WHERE ordinal=2 GROUP BY visible ORDER BY visible').fetchall()
                self.assertEqual(rows, [(0, 800, hidden, hidden), (1, 2400, 0, 0)])
