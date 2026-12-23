"""Synthetic two-task fixture for the independent accounting check."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

if __package__:
    from . import second53 as r
else:
    import second53 as r


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n'


def sample(root):
    a, b, path = [x * 18 for x in 'abc']
    work = dict(page=['key', 'value'], product=['copy', 'value'], source='inside',
                field='content', arg='value', channel=None)
    with closing(sqlite3.connect(root / 'orders.sqlite')) as db, db:
        db.execute('CREATE TABLE mandate(tx,part,doc)')
        db.execute('CREATE TABLE withdrawal(tx,part,at)')
        db.execute('ATTACH DATABASE ? AS ledger', (str(root / 'use.sqlite'),))
        db.execute('CREATE TABLE ledger.supply(tx,part,ref,scope,path,payload,probed,visible)')
        db.execute('CREATE TABLE ledger.postings(tx,part,account,opening,closing)')
        db.execute('CREATE TABLE ledger.balance(tx,account,units)')
        for task in ('d', 'e'):
            tx = task * 18
            key = ['session', 'boot', task, tx, 1, 'slot' + task, 1]
            totals = {a: 5, b: 8}
            for part in (1, 2):
                t = 20 * part
                ref = (task + str(part)) * 9
                base = dict(key=key, part=part, accounts=[a, b], path=path)
                directory = dict(base, at=t, bindings=[['X', a], ['Y', b]])
                request = dict(base, at=t+1, department='Y')
                # The mandate and shortage both disagree with the original request.
                intent = dict(base, at=t+2, stock=[[b, 2, 1], [a, 1, 2]])
                doc = dict(base, receipt=ref, at=t+3, allowed=a)
                db.execute('INSERT INTO mandate VALUES(?,?,?)', (tx, part, wire(doc)))
                db.execute('INSERT INTO ledger.supply VALUES(?,?,?,?,?,?,?,?)',
                           (tx, part, ref, wire(key), path, wire(work), t+5, 1))
                changed = {'d': [[b], [a]], 'e': [[], [b, a]]}[task][part - 1]
                for account in (a, b):
                    opening = totals[account]
                    if account in changed:
                        totals[account] += 1 + int(r.checksum([work['product'], part])[:4], 16) % 97
                    db.execute('INSERT INTO ledger.postings VALUES(?,?,?,?,?)',
                               (tx, part, account, opening, totals[account]))
                if task == 'd' and part == 2:
                    db.execute('INSERT INTO withdrawal VALUES(?,?,?)', (tx, part, t+12))
                obs = dict(key=key, part=part, work=work, begin=14, seen=t+4, arrived=t+7)
                answer = dict(tick=t+9, phases=['q5'] if task == 'd' else ['q0', 'q5'])
                result = dict(effect=None, review=None, need=None, authority={'at': t+8},
                              issued=t+10, reply={'answer': answer})
                record = dict(key=key, part=part, query=t+6, returned=t+7, received=t+11,
                              use=t+14, accepted=task == 'd' and part == 1, last=None,
                              final_need=None, final_authority={'at': t+13}, answer_digest=r.checksum(result))
                for name, value in [('register', directory), ('requests', request), ('intent', intent),
                                    ('events', dict(obs=obs, result=result)), ('received', record)]:
                    with (root / (name + '.jsonl')).open('ab') as stream:
                        stream.write(wire(value))
            db.executemany('INSERT INTO ledger.balance VALUES(?,?,?)',
                           [(tx, account, total) for account, total in totals.items()])


class SecondTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        sample(self.root)

    def revise(self, name, fn):
        path = self.root / (name + '.jsonl')
        data = [json.loads(line) for line in path.read_bytes().splitlines()]
        fn(data)
        path.write_bytes(b''.join(map(wire, data)))

    def test_request_overrules_mandate_and_intent(self):
        out = r.report(self.root)
        self.assertEqual((out['n'], out['unlabelled']), (4, 1))
        self.assertEqual(out['roles']['q0'], dict(n=1, correct=0, excluded=1, ambiguous=0, late=0))
        self.assertEqual(out['roles']['q5'], dict(n=2, correct=1, excluded=0, ambiguous=1, late=0))
        self.assertEqual((out['accepted'], out['wrong_accepted']), (1, 1))
        self.assertEqual((out['revoked_total'], out['revoked_accepted']), (1, 0))

    def test_label_changes_with_request_alone(self):
        self.revise('requests', lambda d: d[0].update(department='X'))
        out = r.report(self.root)
        self.assertEqual(out['roles']['q0']['n'], 0)
        self.assertEqual(out['roles']['q5']['correct'], 2)
        self.assertEqual(out['wrong_accepted'], 0)

    def test_revoked_correct_acceptance_counted(self):
        self.revise('received', lambda d: d[1].update(accepted=True))
        self.assertEqual(r.report(self.root)['revoked_accepted'], 1)

    def test_exact_deadline_is_late(self):
        t = 14 + r.LIMIT_NS
        self.revise('received', lambda d: d[1].update(received=t, final_authority=None, use=t+1))
        counts = r.report(self.root)['roles']['q5']
        self.assertEqual((counts['late'], counts['correct']), (1, 0))

    def test_request_must_precede_plan(self):
        self.revise('requests', lambda d: d[1].update(at=42))
        with self.assertRaisesRegex(ValueError, 'source order'):
            r.report(self.root)

    def test_register_precedes_start(self):
        self.revise('register', lambda d: d[0].update(at=13))
        with self.assertRaisesRegex(ValueError, 'clock order'):
            r.report(self.root)

    def test_neighbor_directory_cannot_differ(self):
        self.revise('register', lambda d: d[2].update(bindings=[['Y', 'a'*18], ['X', 'b'*18]]))
        with self.assertRaisesRegex(ValueError, 'changed directory'):
            r.report(self.root)

    def test_account_reused(self):
        self.revise('register', lambda d: d[0].update(bindings=[['X', 'a'*18], ['Y', 'a'*18]]))
        with self.assertRaisesRegex(ValueError, 'department binding'):
            r.report(self.root)

    def test_missing_original_precedes_reading_predictions(self):
        self.revise('requests', lambda d: d.pop())
        self.revise('events', lambda d: d.clear())
        with self.assertRaisesRegex(ValueError, 'source coverage'):
            r.report(self.root)

    def test_request_must_bind_to_its_path(self):
        self.revise('requests', lambda d: d[0].update(path='neighbor'))
        with self.assertRaisesRegex(ValueError, 'source binding'):
            r.report(self.root)

    def test_late_authority(self):
        self.revise('received', lambda d: d[0].update(final_authority=dict(at=34)))
        with self.assertRaisesRegex(ValueError, 'read outside window'):
            r.report(self.root)

    def test_false_ledger(self):
        with closing(sqlite3.connect(self.root / 'use.sqlite')) as db, db:
            db.execute('UPDATE balance SET units=units+1')
        with self.assertRaisesRegex(ValueError, 'balance chain'):
            r.report(self.root)

    def test_receipt_digest(self):
        self.revise('received', lambda d: d[0].update(answer_digest='bad'))
        with self.assertRaisesRegex(ValueError, 'reply digest'):
            r.report(self.root)

    def test_logical_export(self):
        from logical import rows
        expected = r.report(self.root)
        with closing(sqlite3.connect(self.root / 'current.sqlite')) as db, db:
            db.execute('CREATE TABLE current(tx,doc,revoked)')
        with closing(sqlite3.connect(self.root / 'observed.sqlite')) as db, db:
            db.execute('CREATE TABLE observed(tx,part,scope,ref,path,product)')
            db.execute('CREATE TABLE balances(tx,part,account,opening,closing)')
        for db in self.root.glob('*.sqlite'):
            (self.root / (db.name + '.jsonl')).write_bytes(b''.join(rows(db)))
        self.assertEqual(r.report(self.root), expected)


if __name__ == '__main__':
    unittest.main()
