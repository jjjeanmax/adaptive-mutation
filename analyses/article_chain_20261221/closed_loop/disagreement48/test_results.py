"""Cross-check the measured scope, registered releases and ordering."""
from contextlib import closing
import json
import sqlite3
from unittest import TestCase

from disagreement48 import compare, run
from ledger48 import audit, score


class Archive(TestCase):
    def test_pins_and_counts(self):
        for folder, engine in [(audit.OBS, audit), (compare.OBS, run)]:
            summary = json.loads((folder.parent/'result.json').read_bytes())
            self.assertEqual((summary['blocks'],summary['episodes'],summary['calls'],summary['sqlite_rows']),
                             (160,1600,22400,6400))
            pins = json.loads((folder/'public.json').read_bytes())
            self.assertEqual(pins['pin'],summary['pin'])
            current = engine.run.pins() if engine is audit else engine.pins()
            self.assertEqual(pins['code'],audit.before_zone_digests(current))
            with self.assertRaises(ValueError):
                engine.load(folder, summary['pin'], '0'*64)

    def test_inventory_does_not_change_with_receipts(self):
        for folder in (audit.OBS,compare.OBS):
            with audit.open_db(folder/'initial.sqlite') as before, \
                    audit.open_db(folder/'recipient.sqlite') as after, \
                    closing(sqlite3.connect(':memory:')) as forged:
                after.backup(forged)
                forged.execute('UPDATE positions SET balance=balance+1 WHERE rowid=1')
                with self.assertRaises(ValueError):
                    audit.inventory(before,forged,[])

    def test_deadlines_and_unknowns(self):
        pairs = {(1,'a'):None,(2,'a'):1}
        self.assertEqual(score.previous.comparison(pairs,pairs)['unknown'],1)
        self.assertEqual(score.previous.timing([249999999,250000000])['under_250ms'],1)
        self.assertEqual(score.previous.favorable(None,0),0)
        self.assertIsNone(score.previous.favorable(None,1))

    def test_wrong_ledger_rejected_even_if_message_and_recorder_agree(self):
        folder = compare.OBS
        summary = json.loads((folder.parent/'result.json').read_bytes())
        data = run.load(folder,summary['pin'],summary['index'])
        for i in range(1600):
            r = data['calls'][i*14+2]['reply']
            if r['answer']['ledger']:
                r['answer']['ledger'][0][-1]+=1
                data['recorder'][i*6]=r
                break
        else:
            self.fail('missing all prior transactions')
        with audit.open_db(folder/'initial.sqlite') as before, \
                audit.open_db(folder/'recipient.sqlite') as after:
            with self.assertRaises(ValueError):
                run.reconcile(data,before,after)
