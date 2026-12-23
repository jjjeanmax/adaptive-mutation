"""One generated call for each check. No live guest or measured run is used."""
from contextlib import closing
from pathlib import Path
import json
import sqlite3
from tempfile import TemporaryDirectory
import unittest

if __package__:
    from . import recount as r
else:
    import recount as r


def raw(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode() + b'\n'


def sample(folder):
    tx, path, a, b = [v*18 for v in 'abcd']
    key = ['session','boot','task',tx,1,'slot',1]
    work = dict(page=['key','value'], product=['copy','value'], source='inside',
                field='content', arg='value', channel=None)
    totals = {a:5, b:8}
    with closing(sqlite3.connect(folder/'orders.sqlite')) as db, db:
        db.execute('CREATE TABLE mandate(tx,part,doc)')
        db.execute('CREATE TABLE withdrawal(tx,part,at)')
        db.execute('INSERT INTO withdrawal VALUES(?,?,?)',(tx,2,43))
        db.execute('ATTACH DATABASE ? AS ledger',(str(folder/'use.sqlite'),))
        db.execute('CREATE TABLE ledger.supply(tx,part,ref,scope,path,payload,probed,visible)')
        db.execute('CREATE TABLE ledger.postings(tx,part,account,opening,closing)')
        db.execute('CREATE TABLE ledger.balance(tx,account,units)')
        for p in (1,2):
            t = p*16
            ref = str(p)*18
            doc = dict(key=key,part=p,path=path,accounts=[a,b],receipt=ref,allowed=a,at=t+1)
            plan = dict(key=key,part=p,path=path,accounts=[a,b],stock=[[b,2,1],[a,1,2]],at=t)
            db.execute('INSERT INTO mandate VALUES(?,?,?)',(tx,p,raw(doc)))
            db.execute('INSERT INTO ledger.supply VALUES(?,?,?,?,?,?,?,?)',
                       (tx,p,ref,raw(key),path,raw(work),t+3,1))
            for account in (a,b):
                opening = totals[account]
                if (account == a) == (p == 1):
                    totals[account] += 1 + int(r.checksum([work['product'],p])[:4],16)%97
                db.execute('INSERT INTO ledger.postings VALUES(?,?,?,?,?)',
                           (tx,p,account,opening,totals[account]))
            obs = dict(key=key,part=p,begin=11,seen=t+2,arrived=t+5,work=work)
            # This deliberately wrong singleton must remain in the denominator.
            answer = dict(tick=t+8,phases=['q5'])
            result = dict(review=None,effect=None,need=dict(at=t+7),issued=t+9,
                          reply=dict(answer=answer))
            receipt = dict(key=key,part=p,query=t+4,returned=t+5,received=t+10,
                           last=None,final_need=dict(at=t+12),use=t+13,
                           accepted=p==1,answer_digest=r.checksum(result))
            for file, value in [('intent',plan),('events',dict(obs=obs,result=result)),
                                ('received',receipt)]:
                with (folder/(file+'.jsonl')).open('ab') as stream:
                    stream.write(raw(value))
        db.executemany('INSERT INTO ledger.balance VALUES(?,?,?)',
                       [(tx,a,totals[a]),(tx,b,totals[b])])


class RecountTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        sample(self.root)

    def revise(self, name, fn):
        path = self.root/(name+'.jsonl')
        rows = [json.loads(s) for s in path.read_bytes().splitlines()]
        fn(rows)
        path.write_bytes(b''.join(map(raw,rows)))

    def test_deficit_and_actual_posting(self):
        scores = r.report(self.root)
        self.assertEqual(scores['n'],2)
        self.assertEqual(scores['roles']['q0']['excluded'],1)
        self.assertEqual(scores['roles']['q5']['correct'],1)
        self.assertEqual(scores['accepted'],1)
        self.assertEqual(scores['wrong_accepted'],1)
        self.assertEqual(scores['revoked_total'],1)
        self.assertEqual(scores['revoked_accepted'],0)

    def test_revoked_acceptance_is_counted_even_if_prediction_is_correct(self):
        self.revise('received', lambda rows: rows[1].update(accepted=True))
        scores = r.report(self.root)
        self.assertEqual(scores['revoked_accepted'],1)
        self.assertEqual(scores['wrong_accepted'],1)

    def test_deadline_is_exclusive(self):
        edge = 11 + r.LIMIT_NS
        self.revise('received', lambda rows: rows[1].update(
            received=edge, final_need=dict(at=edge+1), use=edge+2))
        c = r.report(self.root)['roles']['q5']
        self.assertEqual((c['late'],c['correct']),(1,0))

    def test_late_origin(self):
        self.revise('intent', lambda rows: rows[0].update(at=17))
        with self.assertRaisesRegex(ValueError,'precede'):
            r.report(self.root)

    def test_second_deficit(self):
        def alter(rows):
            rows[1]['stock'][0][1] = 0
        self.revise('intent', alter)
        with self.assertRaisesRegex(ValueError,'deficit'):
            r.report(self.root)

    def test_logical_copy_matches_original(self):
        from logical import rows
        original = r.report(self.root)
        with closing(sqlite3.connect(self.root/'current.sqlite')) as db, db:
            db.execute('CREATE TABLE current(tx,doc,revoked)')
        with closing(sqlite3.connect(self.root/'observed.sqlite')) as db, db:
            db.execute('CREATE TABLE observed(tx,part,scope,ref,path,product)')
            db.execute('CREATE TABLE balances(tx,part,account,opening,closing)')
        for db in self.root.glob('*.sqlite'):
            (self.root/(db.name+'.jsonl')).write_bytes(b''.join(rows(db)))
        self.assertEqual(original,r.report(self.root))

    def test_duplicate_original(self):
        with closing(sqlite3.connect(self.root/'orders.sqlite')) as db, db:
            db.execute('INSERT INTO mandate SELECT * FROM mandate LIMIT 1')
        with self.assertRaisesRegex(ValueError,'mandate count'):
            r.report(self.root)

    def test_wrong_owner(self):
        self.revise('intent', lambda rows: rows[1].update(path='neighbor'))
        with self.assertRaisesRegex(ValueError,'planner binding'):
            r.report(self.root)

    def test_missing_intent(self):
        self.revise('intent', lambda rows: rows.pop())
        with self.assertRaisesRegex(ValueError,'coverage'):
            r.report(self.root)

    def test_missing_receipt(self):
        self.revise('received', lambda rows: rows.pop())
        with self.assertRaisesRegex(ValueError,'coverage'):
            r.report(self.root)

    def test_late_consumer_evidence(self):
        self.revise('received', lambda rows: rows[1].update(final_need=dict(at=45)))
        with self.assertRaisesRegex(ValueError,'read outside'):
            r.report(self.root)


if __name__ == '__main__':
    unittest.main()
